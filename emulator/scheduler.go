package emulator

import (
	"fmt"

	"github.com/sisi0318/gonidbg/internal/emu"
)

// Cooperative thread scheduler: each pthread_create'd guest thread becomes a
// fiber with its own guest stack, isolated bionic TLS block (TPIDR_EL0 +
// pthread_internal_t), distinct kernel tid, and saved CPUContext.

const (
	fiberStackSize = 0x100000 // 1 MiB guest stack per fiber
	fiberTLSSize   = 0x004000 // 16 KiB isolated TLS + pthread_internal_t per fiber
	fiberSliceCap  = 20000    // serviced syscalls per slice before preemption
	fiberMaxSlices = 80       // cap total slices per fiber (bounds daemon loops)
	schedMaxRounds = 100000   // safety bound on scheduler rounds
)

type fiberState int

const (
	fsRunnable fiberState = iota // fresh, or resumable now
	fsWaiting                    // parked on a futex uaddr (only a wake resumes it)
	fsSleeping                   // yielded (nanosleep/preempt); runnable next round
	fsParked                     // slice budget spent; only a futex wake resumes it
	fsDone                       // returned
)

const (
	yieldNone = iota
	yieldPreempt
	yieldFutexWait
	yieldSleep
)

// AArch64 syscall numbers & futex operations intercepted by the scheduler.
const (
	sysNRfutex          = 98
	sysNRnanosleep      = 101
	sysNRclockNanosleep = 115
	sysNRschedYield     = 124

	futexOpWait       = 0
	futexOpWake       = 1
	futexOpWakeOp     = 5
	futexOpWaitBitset = 9
	futexOpWakeBitset = 10
)

// fiber is one guest thread spawned via pthread_create.
type fiber struct {
	id       int
	tid      int
	routine  uint64         // start_routine
	arg      uint64         // its argument
	sp       uint64         // dedicated stack top
	stack    uint64         // base of the stack mapping (0 once released)
	tls      uint64         // dedicated bionic TLS block (0 once released)
	started  bool           // false until first run
	ctx      emu.CPUContext // saved full CPU context while suspended
	state    fiberState
	waitAddr uint64 // futex uaddr it parked on
	slices   int    // slices consumed (budget)
	ret      uint64 // start_routine's return value, once state == fsDone
}

// newFiber registers a pthread_create'd start routine as a runnable fiber with
// its own stack and isolated bionic TLS block. It runs on the next RunThreads.
func (e *Emulator) newFiber(routine, arg uint64) *fiber {
	e.nextFiberID++
	base := e.Alloc(fiberStackSize, emu.ProtRead|emu.ProtWrite)
	tls := e.Alloc(fiberTLSSize, emu.ProtRead|emu.ProtWrite)
	// Populate bionic TLS slots: slot[0] = self, slot[1] = pthread_internal_t*.
	_ = putU64(e.be, tls+0*8, tls)
	_ = putU64(e.be, tls+1*8, tls+0x1000)
	tid := e.kctx.Pid + e.nextFiberID
	// pthread_internal_t.tid sits at offset 0x10 on LP64 bionic sdk23.
	_ = e.WriteU32(tls+0x1000+0x10, uint32(tid))

	f := &fiber{
		id:      e.nextFiberID,
		tid:     tid,
		routine: routine,
		arg:     arg,
		sp:      base + fiberStackSize - 0x200, // 16-aligned, headroom
		stack:   base,
		tls:     tls,
		state:   fsRunnable,
	}
	e.fibers = append(e.fibers, f)
	return f
}

// PendingThreads reports how many fibers are not yet finished.
func (e *Emulator) PendingThreads() int {
	n := 0
	for _, f := range e.fibers {
		if f.state != fsDone {
			n++
		}
	}
	return n
}

// RunThreads runs all spawned fibers cooperatively until none can make progress.
// The main thread's full CPU state (including TPIDR_EL0) is snapshotted and
// restored around the run. Returns the number of slices executed.
func (e *Emulator) RunThreads() (int, error) {
	if e.closed() {
		return 0, errClosed
	}
	if !e.anyRunnable() {
		return 0, nil
	}
	mainCtx, err := e.be.SaveContext()
	if err != nil {
		return 0, fmt.Errorf("scheduler: save main context: %w", err)
	}
	defer func() {
		e.kctx.Tid = 0
		_ = e.be.RestoreContext(mainCtx)
		_ = mainCtx.Free()
		e.topSPValid = false
	}()

	ran := 0
	for round := 0; round < schedMaxRounds; round++ {
		progressed := false
		for _, f := range e.fibers {
			if f.state != fsRunnable && f.state != fsSleeping {
				continue
			}
			if f.slices >= fiberMaxSlices {
				e.parkFiber(f)
				continue
			}
			if err := e.runFiberSlice(f); err != nil {
				return ran, err
			}
			ran++
			progressed = true
		}
		if !progressed {
			break
		}
	}
	return ran, nil
}

func (e *Emulator) anyRunnable() bool {
	for _, f := range e.fibers {
		if f.state == fsRunnable || f.state == fsSleeping {
			return true
		}
	}
	return false
}

func (e *Emulator) parkFiber(f *fiber) {
	f.state = fsParked
	if f.ctx != nil {
		_ = f.ctx.Free()
		f.ctx = nil
	}
}

// fiberHandle is the pthread_t handed to the guest for fiber id. The id goes
// in the low half on its own: OR-ing it into 0x7300 made id 256 collide with
// the tag bits, so the 257th thread got the first one's handle.
func fiberHandle(id int) uint64 { return 0x7300<<32 | uint64(uint32(id)) }

// finishFiber marks f done and gives back its stack and TLS mappings. Without
// this every pthread_create on a long-lived emulator kept 1 MiB of guest
// address space for good.
func (e *Emulator) finishFiber(f *fiber) {
	f.state = fsDone
	if f.ctx != nil {
		_ = f.ctx.Free()
		f.ctx = nil
	}
	if f.stack != 0 {
		e.Free(f.stack)
		f.stack = 0
	}
	if f.tls != 0 {
		e.Free(f.tls)
		f.tls = 0
	}
}

// forgetFiber drops a finished fiber from the table once it has been joined.
func (e *Emulator) forgetFiber(f *fiber) {
	for i, x := range e.fibers {
		if x == f {
			e.fibers = append(e.fibers[:i], e.fibers[i+1:]...)
			return
		}
	}
}

func (e *Emulator) fiberByHandle(h uint64) *fiber {
	for _, f := range e.fibers {
		if fiberHandle(f.id) == h {
			return f
		}
	}
	return nil
}

func (e *Emulator) runFiberSlice(f *fiber) error {
	e.curFiber = f
	e.kctx.Tid = f.tid
	e.yieldReason = yieldNone
	e.threadCap, e.threadOps = fiberSliceCap, 0
	e.scCount = 0
	defer func() {
		e.curFiber = nil
		e.kctx.Tid = 0
		e.threadCap = 0
	}()

	startPC := f.routine
	if !f.started {
		if err := e.be.RegWrite(emu.RegSP, f.sp); err != nil {
			return err
		}
		_ = e.be.RegWrite(emu.RegTPIDR_EL0, f.tls)
		_ = e.be.RegWrite(emu.RegX0, f.arg)
		_ = e.be.RegWrite(emu.RegLR, sentinel)
		f.started = true
	} else {
		if f.ctx == nil {
			f.state = fsParked
			return nil
		}
		if err := e.be.RestoreContext(f.ctx); err != nil {
			_ = f.ctx.Free()
			f.ctx = nil
			f.state = fsParked
			return nil
		}
		_ = f.ctx.Free()
		f.ctx = nil
		startPC, _ = e.be.RegRead(emu.RegPC)
	}

	if err := e.be.Start(startPC, sentinel); err != nil {
		if e.cfg.Verbose {
			fmt.Printf("[sched] fiber %d fault: %v\n", f.id, err)
		}
		e.finishFiber(f)
		return nil
	}
	if exited, code := e.GuestExited(); exited {
		return fmt.Errorf("guest exit_group(%d) in fiber %d", code, f.id)
	}

	if pc, _ := e.be.RegRead(emu.RegPC); pc == sentinel {
		f.ret, _ = e.be.RegRead(emu.RegX0)
		e.finishFiber(f)
		return nil
	}
	ctx, err := e.be.SaveContext()
	if err != nil {
		f.state = fsParked
		return nil
	}
	f.ctx = ctx
	f.slices++
	if e.yieldReason == yieldFutexWait {
		f.state, f.waitAddr = fsWaiting, e.yieldAddr
	} else {
		f.state = fsSleeping
	}
	return nil
}

func (e *Emulator) wakeFutex(uaddr uint64, maxWake uint64) int {
	if maxWake == 0 {
		return 0
	}
	n := 0
	for _, f := range e.fibers {
		if (f.state == fsWaiting || f.state == fsParked) && f.waitAddr == uaddr {
			f.state = fsRunnable
			f.waitAddr = 0
			n++
			if uint64(n) >= maxWake {
				break
			}
		}
	}
	return n
}

func (e *Emulator) handleSchedSyscall(b emu.Backend, num uint64) bool {
	switch num {
	case sysNRfutex:
		uaddr, _ := b.RegRead(emu.RegX0)
		op, _ := b.RegRead(emu.RegX1)
		val, _ := b.RegRead(emu.RegX2)
		switch op & 0x7f {
		case futexOpWake, futexOpWakeBitset, futexOpWakeOp:
			maxWake := val
			if maxWake == 0 {
				maxWake = 1
			}
			_ = b.RegWrite(emu.RegX0, uint64(e.wakeFutex(uaddr, maxWake)))
		case futexOpWait, futexOpWaitBitset:
			// Check *uaddr == uint32(val) first per Linux futex semantics; if the
			// word has already changed, return -EAGAIN without parking so we never
			// suffer a lost wakeup.
			if cur, err := e.ReadU32(uaddr); err == nil && cur != uint32(val) {
				const eagain = ^uint64(11 - 1) // -EAGAIN (-11)
				_ = b.RegWrite(emu.RegX0, eagain)
				return true
			}
			_ = b.RegWrite(emu.RegX0, 0)
			if e.curFiber != nil {
				e.yieldReason, e.yieldAddr = yieldFutexWait, uaddr
				_ = b.Stop()
			}
		default:
			_ = b.RegWrite(emu.RegX0, 0)
		}
		return true
	case sysNRnanosleep, sysNRclockNanosleep, sysNRschedYield:
		_ = b.RegWrite(emu.RegX0, 0)
		if e.curFiber != nil {
			e.yieldReason = yieldSleep
			_ = b.Stop()
		}
		return true
	}
	return false
}
