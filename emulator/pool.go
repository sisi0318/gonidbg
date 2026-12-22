package emulator

import (
	"context"
	"fmt"
	"io"
	"maps"
	"runtime"
	"sync"
	"sync/atomic"
)

// Pool manages a fixed-size pool of pre-booted, snapshotted *Emulator workers
// for concurrent request serving (e.g. HTTP/gRPC signature or encryption RPCs).
//
// Each worker is booted once with Config, optionally customized by initFn (e.g.
// ReplaceSymbol, SetProperty, RunThreads, warm-up call), and snapshotted.
// Every Pool.Do (or Pool.Acquire) rewinds the leased worker via Restore before
// handing it out so requests never observe cross-call state drift, and drops
// the hooks and log sinks the previous lease installed on it. If Restore
// fails or a caller marks a Lease as broken, the pool transparently reboots a
// fresh worker in its place.
type Pool struct {
	cfg    Config
	initFn func(*Emulator) error
	ch     chan *poolWorker
	done   chan struct{} // closed by Close; wakes goroutines waiting in Acquire
	size   int

	mu     sync.Mutex
	closed bool

	calls    atomic.Uint64
	errors   atomic.Uint64
	restores atomic.Uint64
	reboots  atomic.Uint64
}

type poolWorker struct {
	emu    *Emulator
	snap   *Snapshot
	obs    observers // as initFn left them
	dirty  bool      // false right after initial Snapshot; true after first use
	broken bool
}

// observers is the host side that watches a guest: what Restore leaves alone,
// but must not outlive the lease that installed it. It typically refers to the
// request being served.
type observers struct {
	hooks    map[*installedHook]struct{}
	logcat   func(prio int, tag, msg string)
	strace   io.Writer
	jniTrace io.Writer
}

func (e *Emulator) observers() observers {
	return observers{maps.Clone(e.hooks), e.cfg.Logcat, e.cfg.Strace, e.cfg.JNITrace}
}

// resetObservers removes every hook that is not in o and puts back its sinks.
func (e *Emulator) resetObservers(o observers) {
	for h := range e.hooks {
		if _, keep := o.hooks[h]; !keep {
			e.removeHook(h)
		}
	}
	e.SetLogcat(o.logcat)
	e.SetStrace(o.strace)
	e.SetJNITrace(o.jniTrace)
}

// PoolStats reports lifetime and point-in-time metrics for a Pool.
type PoolStats struct {
	Size      int
	Available int
	Calls     uint64
	Errors    uint64
	Restores  uint64
	Reboots   uint64
}

// NewPool boots size workers, runs initFn (if non-nil) on each, captures a
// post-init Snapshot per worker, and returns a concurrency-safe Pool.
//
// Workers boot in parallel, so the callbacks in cfg (JNI, FileResolver, ...) are
// called concurrently, as they are later when the pool serves requests. initFn
// runs on one worker at a time.
func NewPool(size int, cfg Config, initFn func(*Emulator) error) (*Pool, error) {
	if size <= 0 {
		return nil, fmt.Errorf("emulator.NewPool: size must be > 0 (got %d)", size)
	}
	p := &Pool{
		cfg:    cfg,
		initFn: initFn,
		ch:     make(chan *poolWorker, size),
		done:   make(chan struct{}),
		size:   size,
	}
	emus, errs := make([]*Emulator, size), make([]error, size)
	var wg sync.WaitGroup
	slots := make(chan struct{}, runtime.GOMAXPROCS(0))
	for i := range emus {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			emus[i], errs[i] = New(cfg)
		}()
	}
	wg.Wait()

	workers := make([]*poolWorker, size)
	for i, e := range emus {
		err := errs[i]
		if err == nil {
			workers[i], err = p.initWorker(e) // closes e if it fails
			emus[i] = nil
		}
		if err != nil {
			for j := range emus {
				workers[j].close()
				if emus[j] != nil {
					_ = emus[j].Close()
				}
			}
			return nil, fmt.Errorf("emulator.NewPool: worker %d: %w", i, err)
		}
	}
	for _, w := range workers {
		p.ch <- w
	}
	return p, nil
}

func (p *Pool) bootWorker() (*poolWorker, error) {
	e, err := New(p.cfg)
	if err != nil {
		return nil, err
	}
	return p.initWorker(e)
}

// initWorker turns a booted emulator into a worker, or closes it.
func (p *Pool) initWorker(e *Emulator) (*poolWorker, error) {
	if p.initFn != nil {
		if err := p.initFn(e); err != nil {
			_ = e.Close()
			return nil, err
		}
	}
	snap, err := e.Snapshot()
	if err != nil {
		_ = e.Close()
		return nil, err
	}
	return &poolWorker{emu: e, snap: snap, obs: e.observers()}, nil
}

func (w *poolWorker) close() {
	if w == nil {
		return
	}
	if w.snap != nil {
		w.snap.Free()
		w.snap = nil
	}
	if w.emu != nil {
		_ = w.emu.Close()
		w.emu = nil
	}
}

// Lease holds exclusive ownership of one pooled Emulator until Release.
type Lease struct {
	pool     *Pool
	worker   *poolWorker
	released bool
}

// Emu returns the exclusively leased Emulator instance.
func (l *Lease) Emu() *Emulator {
	if l == nil || l.worker == nil {
		return nil
	}
	return l.worker.emu
}

// Discard marks the leased worker for full reboot when Release is called (use
// after an unrecoverable guest fault or timeout).
func (l *Lease) Discard() {
	if l != nil && l.worker != nil {
		l.worker.broken = true
	}
}

// Release returns the leased worker to the Pool (or closes it if the Pool was
// closed while the lease was held). Safe to call more than once.
func (l *Lease) Release() {
	if l == nil || l.released {
		return
	}
	l.released = true
	if l.worker != nil && l.worker.emu != nil {
		l.worker.emu.leaseCtx = nil
	}
	l.pool.putWorker(l.worker)
	l.worker = nil
}

// Acquire checks out a pristine worker, respecting ctx cancellation/deadline.
// ctx stays attached to the worker until Release: guest calls made on it are
// stopped, and fail with ctx.Err(), if ctx ends while they run.
// Always call Lease.Release() when done (or prefer Pool.Do).
func (p *Pool) Acquire(ctx context.Context) (*Lease, error) {
	if p.isClosed() {
		return nil, errPoolClosed
	}
	var w *poolWorker
	select {
	case w = <-p.ch:
	case <-p.done:
		// Close does not put workers back, so without this a goroutine waiting
		// here with a context that never ends would wait forever.
		return nil, errPoolClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if p.isClosed() {
		w.close()
		return nil, errPoolClosed
	}
	if w.broken {
		nw, err := p.reboot(w)
		if err != nil {
			p.putWorker(w)
			return nil, err
		}
		w = nw
	} else if w.dirty {
		if err := w.emu.Restore(w.snap); err != nil {
			nw, rerr := p.reboot(w)
			if rerr != nil {
				p.putWorker(w)
				return nil, fmt.Errorf("pool restore failed (%v) and reboot failed: %w", err, rerr)
			}
			w = nw
		} else {
			w.emu.resetObservers(w.obs)
			p.restores.Add(1)
		}
	}
	w.dirty = true
	// The same context that bounded the wait bounds the work: if it ends while
	// the guest is running, the call is stopped instead of holding the worker.
	w.emu.leaseCtx = ctx
	return &Lease{pool: p, worker: w}, nil
}

// Do acquires a pristine worker, runs fn(e), and releases the worker back to
// the pool even if fn errors or panics. ctx bounds both the wait for a worker
// and the guest calls fn makes on it (see Acquire).
func (p *Pool) Do(ctx context.Context, fn func(e *Emulator) error) (err error) {
	lease, err := p.Acquire(ctx)
	if err != nil {
		return err
	}
	p.calls.Add(1)
	defer func() {
		if r := recover(); r != nil {
			lease.Discard()
			p.errors.Add(1)
			lease.Release()
			panic(r)
		}
		if err != nil {
			// The worker stays in the pool: the Restore before its next lease
			// rewinds whatever the failed call left behind, exit latch included.
			p.errors.Add(1)
		}
		lease.Release()
	}()
	return fn(lease.Emu())
}

func (p *Pool) reboot(old *poolWorker) (*poolWorker, error) {
	nw, err := p.bootWorker()
	if err != nil {
		old.broken = true
		return nil, err
	}
	old.close()
	p.reboots.Add(1)
	return nw, nil
}

func (p *Pool) putWorker(w *poolWorker) {
	if w == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		w.close()
		return
	}
	p.ch <- w
}

func (p *Pool) isClosed() bool {
	p.mu.Lock()
	c := p.closed
	p.mu.Unlock()
	return c
}

// Stats returns a snapshot of Pool metrics.
func (p *Pool) Stats() PoolStats {
	return PoolStats{
		Size:      p.size,
		Available: len(p.ch),
		Calls:     p.calls.Load(),
		Errors:    p.errors.Load(),
		Restores:  p.restores.Load(),
		Reboots:   p.reboots.Load(),
	}
}

// Close shuts down the pool and frees all currently idle workers; any leased
// workers are freed as soon as their Lease.Release() runs.
func (p *Pool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	close(p.done)
	p.mu.Unlock()

	for {
		select {
		case w := <-p.ch:
			w.close()
		default:
			return nil
		}
	}
}

var errPoolClosed = fmt.Errorf("emulator.Pool: closed")
