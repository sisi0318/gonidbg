// Tests of the guest thread scheduler. Most of these situations used to hang the
// host, end the process or silently produce a wrong result.
package emulator

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sisi0318/gonidbg/internal/emu"
)

const insnRet = 0xd65f03c0

// bootWith boots native.so on one engine with a modified Config.
func bootWith(t *testing.T, engine string, mod func(*Config)) *Emulator {
	t.Helper()
	cfg := Config{SOPath: "../examples/native/native.so", AssetRoot: "../assets", Engine: engine}
	mod(&cfg)
	e, err := New(cfg)
	if err != nil {
		t.Fatalf("boot: %v", err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e
}

// startThread calls the guest's pthread_create and returns the handle.
func startThread(t *testing.T, e *Emulator, fn, arg uint64) uint64 {
	t.Helper()
	slot := e.Malloc(16)
	defer e.Free(slot)
	if rc, err := e.CallSymbol("pthread_create", slot, 0, fn, arg); err != nil || rc != 0 {
		t.Fatalf("pthread_create = %d, %v", rc, err)
	}
	h, err := e.ReadU64(slot)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// joinThread calls the guest's pthread_join and returns the thread's result.
func joinThread(t *testing.T, e *Emulator, h uint64) uint64 {
	t.Helper()
	slot := e.Malloc(16)
	defer e.Free(slot)
	if rc, err := e.CallSymbol("pthread_join", h, slot); err != nil || rc != 0 {
		t.Fatalf("pthread_join = %d, %v", rc, err)
	}
	v, _ := e.ReadU64(slot)
	return v
}

func runThreads(t *testing.T, e *Emulator) {
	t.Helper()
	if _, err := e.RunThreads(); err != nil {
		t.Fatalf("RunThreads: %v", err)
	}
}

// writeTimespec allocates a struct timespec.
func writeTimespec(e *Emulator, d time.Duration) uint64 {
	p := e.Malloc(16)
	_ = e.WriteU64(p, uint64(d/time.Second))
	_ = e.WriteU64(p+8, uint64(d%time.Second))
	return p
}

// pthread_join has to wait for the thread. It used to return 0 with a NULL
// result unless RunThreads had been called in between.
func TestJoinRunsTheThread(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		h := startThread(t, e, mustSym(t, e, "fib"), 10)
		if got := joinThread(t, e, h); got != 55 {
			t.Errorf("joined thread returned %d, want fib(10) = 55", got)
		}
		if r, err := e.CallSymbol("add", 2, 3); err != nil || r != 5 {
			t.Errorf("add afterwards = %d, %v", r, err)
		}
	})
}

// joinCode is a thread body that joins another: x0 -> {handle, &pthread_join, result}.
var joinCode = []uint32{
	0xa9be7bfd, // stp x29, x30, [sp, #-32]!
	0xf9000bf3, // str x19, [sp, #16]
	0xaa0003f3, // mov x19, x0
	0xf9400669, // ldr x9, [x19, #8]
	0xf9400260, // ldr x0, [x19]
	0x91004261, // add x1, x19, #16
	0xd63f0120, // blr x9
	0xf9400a60, // ldr x0, [x19, #16]
	0xf9400bf3, // ldr x19, [sp, #16]
	0xa8c27bfd, // ldp x29, x30, [sp], #32
	insnRet,
}

// A thread that joins one which has not run yet is suspended until it has.
func TestJoinFromAThread(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		arg := e.Malloc(32)
		joiner := startThread(t, e, writeCode(t, e, joinCode...), arg)
		target := startThread(t, e, mustSym(t, e, "fib"), 10)
		_ = e.WriteU64(arg, target)
		_ = e.WriteU64(arg+8, mustSym(t, e, "pthread_join"))
		if got := joinThread(t, e, joiner); got != 55 {
			t.Errorf("thread joining fib(10) returned %d, want 55", got)
		}
		if n := e.PendingThreads(); n != 0 {
			t.Errorf("%d threads left", n)
		}
	})
}

// The main thread blocking on a semaphore another thread will post. FUTEX_WAIT
// used to return at once without running anyone, so sem_wait retried forever —
// outside the MaxSyscalls guard, so nothing ever ended it.
func TestMainThreadWaitsForAThread(t *testing.T) {
	for _, engine := range emu.Available() {
		t.Run(engine, func(t *testing.T) {
			e := bootWith(t, engine, func(c *Config) { c.CallTimeout = 10 * time.Second })
			sem := e.Malloc(64)
			for round := 0; round < 100; round++ { // more waits than one RunThreads allows slices
				if _, err := e.CallSymbol("sem_init", sem, 0, 0); err != nil {
					t.Fatal(err)
				}
				h := startThread(t, e, mustSym(t, e, "sem_post"), sem)
				if r, err := e.CallSymbol("sem_wait", sem); err != nil || r != 0 {
					t.Fatalf("round %d: sem_wait = %d, %v", round, int32(r), err)
				}
				joinThread(t, e, h)
			}
		})
	}
}

// With nobody left to post, the wait must end in an error that says why.
func TestMainThreadDeadlockIsReported(t *testing.T) {
	for _, engine := range emu.Available() {
		t.Run(engine, func(t *testing.T) {
			e := bootWith(t, engine, func(c *Config) { c.CallTimeout = 10 * time.Second })
			sem := e.Malloc(64)
			_, _ = e.CallSymbol("sem_init", sem, 0, 0)
			if _, err := e.CallSymbol("sem_wait", sem); err == nil || !strings.Contains(err.Error(), "deadlock") {
				t.Errorf("sem_wait with no other thread returned %v, want a deadlock error", err)
			}
			if r, err := e.CallSymbol("add", 2, 3); err != nil || r != 5 {
				t.Errorf("add afterwards = %d, %v", r, err)
			}
			// Joining a thread that can never finish is reported by the call itself.
			h := startThread(t, e, mustSym(t, e, "sem_wait"), sem)
			if rc, err := e.CallSymbol("pthread_join", h, 0); err != nil || rc != 35 {
				t.Errorf("pthread_join of a blocked thread = %d, %v; want EDEADLK (35)", rc, err)
			}
		})
	}
}

// sleepUntilSet(flag, timespec) polls *flag, sleeping in between; returns 7.
var sleepUntilSet = []uint32{
	0xaa0003ea, // mov x10, x0
	0xaa0103eb, // mov x11, x1
	0xb9400149, // ldr w9, [x10]
	0x350000c9, // cbnz w9, +24
	0xaa0b03e0, // mov x0, x11
	0xd2800001, // mov x1, #0
	0xd2800ca8, // mov x8, #101 (nanosleep)
	0xd4000001, // svc #0
	0x17fffffa, // b -24
	0xd28000e0, // mov x0, #7
	insnRet,
}

// setFlag(flag) stores 1 and returns.
var setFlag = []uint32{0x52800029, 0xb9000009, insnRet}

// Polling with sleeps gives other threads a chance to run, and a poll for
// something that never happens is stopped by the syscall budget. The sleep used
// to do nothing and was not counted, so both cases looped forever.
func TestMainThreadSleepRunsOthers(t *testing.T) {
	for _, engine := range emu.Available() {
		t.Run(engine, func(t *testing.T) {
			e := bootWith(t, engine, func(c *Config) { c.CallTimeout, c.MaxSyscalls = 20*time.Second, 1000 })
			poll := writeCode(t, e, sleepUntilSet...)
			flag, ts := e.Malloc(16), writeTimespec(e, time.Millisecond)
			startThread(t, e, writeCode(t, e, setFlag...), flag)
			if r, err := e.CallFunc(poll, flag, ts); err != nil || r != 7 {
				t.Errorf("poll loop = %d, %v; want 7", r, err)
			}
			_ = e.WriteU32(flag, 0)
			if _, err := e.CallFunc(poll, flag, ts); err == nil || !strings.Contains(err.Error(), "MaxSyscalls") {
				t.Errorf("poll for a flag nobody sets returned %v, want the syscall budget named", err)
			}
		})
	}
}

// pthread_exit ends the calling thread. SYS_exit was treated like exit_group,
// so it ended the process: RunThreads failed and GuestExited stuck at true.
func TestPthreadExitEndsOnlyTheThread(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		a := startThread(t, e, mustSym(t, e, "pthread_exit"), 42)
		b := startThread(t, e, mustSym(t, e, "fib"), 10)
		runThreads(t, e)
		if exited, code := e.GuestExited(); exited {
			t.Fatalf("pthread_exit marked the process as exited (code %d)", code)
		}
		if got := joinThread(t, e, a); got != 42 {
			t.Errorf("pthread_join after pthread_exit(42) = %d", got)
		}
		if got := joinThread(t, e, b); got != 55 {
			t.Errorf("the other thread returned %d, want 55", got)
		}
	})
}

// A thread runs in slices, 80 per RunThreads. That used to be its budget for
// life: after 80 it could never run again, and nothing said so.
func TestThreadResumesInLaterRunThreads(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		h := startThread(t, e, writeCode(t, e,
			0xd2801909, // mov x9, #200
			0xd2800f88, // mov x8, #124 (sched_yield)
			0xd4000001, // svc #0
			0xf1000529, // subs x9, x9, #1
			0x54ffffa1, // b.ne -12
			0xd2800540, // mov x0, #42
			insnRet), 0)
		runs := 0
		for ; e.PendingThreads() > 0 && runs < 10; runs++ {
			runThreads(t, e)
		}
		if n := e.PendingThreads(); n != 0 {
			t.Fatalf("thread still pending after %d RunThreads", runs)
		}
		if runs == 1 {
			t.Error("200 yields fit in one RunThreads; the test no longer covers resuming")
		}
		if got := joinThread(t, e, h); got != 42 {
			t.Errorf("thread returned %d, want 42", got)
		}
	})
}

// RunThreads obeys CallTimeout and a context like any guest call. A thread
// spinning without syscalls used to hold it forever.
func TestRunThreadsIsBounded(t *testing.T) {
	for _, engine := range emu.Available() {
		t.Run(engine, func(t *testing.T) {
			e := bootWith(t, engine, func(c *Config) { c.CallTimeout = 50 * time.Millisecond })
			startThread(t, e, writeCode(t, e, spinForever), 0)
			start := time.Now()
			if _, err := e.RunThreads(); !errors.Is(err, ErrCallTimeout) {
				t.Errorf("RunThreads with a spinning thread returned %v, want ErrCallTimeout", err)
			}
			e.cfg.CallTimeout = 0
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			if _, err := e.RunThreadsContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("RunThreadsContext returned %v, want context.DeadlineExceeded", err)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("two 50 ms limits took %s", d)
			}
			if r, err := e.CallSymbol("add", 2, 3); err != nil || r != 5 {
				t.Errorf("add afterwards = %d, %v", r, err)
			}
		})
	}
}

// A thread busy-waiting for another one, without syscalls, must be preempted.
func TestSpinningThreadIsPreempted(t *testing.T) {
	for _, engine := range emu.Available() {
		t.Run(engine, func(t *testing.T) {
			e := bootWith(t, engine, func(c *Config) { c.CallTimeout = 10 * time.Second })
			if _, ok := e.be.(emu.SliceRunner); !ok {
				t.Skip("engine cannot bound a run by instruction count")
			}
			flag := e.Malloc(16)
			spin := startThread(t, e, writeCode(t, e,
				0xb9400009, // ldr w9, [x0]
				0x34ffffe9, // cbz w9, -4
				0xd28000e0, // mov x0, #7
				insnRet), flag)
			startThread(t, e, writeCode(t, e, setFlag...), flag)
			if got := joinThread(t, e, spin); got != 7 {
				t.Errorf("spinning thread returned %d, want 7", got)
			}
		})
	}
}

// A host callback inside a thread may call the guest again. That call was not
// recognised as nested, so its return address ended the thread: the rest of the
// thread's function was skipped without an error.
func TestThreadHostCallbackCallsGuest(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		var sum uint64
		_ = e.ReplaceSymbol("uname", func(h *Hook) uint64 {
			_ = h.Emu().WriteBytes(h.Arg(0)+65*4, []byte("aarch64\x00"))
			sum, _ = h.Emu().CallSymbol("add", 2, 3)
			return 0
		})
		h := startThread(t, e, mustSym(t, e, "uname_machine_len"), 0)
		if got := joinThread(t, e, h); got != 7 || sum != 5 {
			t.Errorf("thread returned %d (nested add = %d), want 7 and 5", int64(got), sum)
		}
	})
}

// The nested call of a host callback in a thread may itself block. The thread
// cannot be suspended then, so the others have to run underneath it.
func TestNestedCallInThreadBlocks(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		sem := e.Malloc(64)
		_, _ = e.CallSymbol("sem_init", sem, 0, 0)
		var waitErr error
		_ = e.ReplaceSymbol("uname", func(h *Hook) uint64 {
			_ = h.Emu().WriteBytes(h.Arg(0)+65*4, []byte("aarch64\x00"))
			_, waitErr = h.Emu().CallSymbol("sem_wait", sem)
			return 0
		})
		a := startThread(t, e, mustSym(t, e, "uname_machine_len"), 0)
		b := startThread(t, e, mustSym(t, e, "sem_post"), sem)
		runThreads(t, e)
		if waitErr != nil {
			t.Errorf("sem_wait in the callback: %v", waitErr)
		}
		if got := joinThread(t, e, a); got != 7 {
			t.Errorf("thread returned %d, want 7", int64(got))
		}
		joinThread(t, e, b)
	})
}

// futexWaitCode(word, timespec) is FUTEX_WAIT(word, val 0, timespec).
var futexWaitCode = []uint32{
	0xaa0103e3, // mov x3, x1
	0xd2800001, // mov x1, #0
	0xd2800002, // mov x2, #0
	0xd2800c48, // mov x8, #98 (futex)
	0xd4000001, // svc #0
	insnRet,
}

// A futex wait with a timeout ends with ETIMEDOUT. In a thread it used to wait
// for a wake that never came, on the main thread it reported a wake at once.
func TestTimedFutexWait(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		wait := writeCode(t, e, futexWaitCode...)
		word, ts := e.Malloc(16), writeTimespec(e, time.Millisecond)
		if r, err := e.CallFunc(wait, word, ts); err != nil || r != retETIMEDOUT {
			t.Errorf("main thread: timed wait = %d, %v; want -ETIMEDOUT", int64(r), err)
		}
		// The thread takes one argument, so set X1 up in front of the wait.
		code := append([]uint32{
			0xd2800001 | uint32(ts&0xffff)<<5,     // movz x1, #lo
			0xf2a00001 | uint32(ts>>16&0xffff)<<5, // movk x1, #hi, lsl #16
		}, futexWaitCode...)
		h := startThread(t, e, writeCode(t, e, code...), word)
		runThreads(t, e)
		if n := e.PendingThreads(); n != 0 {
			t.Fatal("thread is still waiting after its timeout")
		}
		if got := joinThread(t, e, h); got != retETIMEDOUT {
			t.Errorf("thread: timed wait = %d, want -ETIMEDOUT", int64(got))
		}
		// A wake before the timeout wins.
		h = startThread(t, e, writeCode(t, e, code...), word)
		waker := startThread(t, e, writeCode(t, e,
			0xd2800021, // mov x1, #1 (FUTEX_WAKE)
			0xd2800022, // mov x2, #1
			0xd2800c48, // mov x8, #98
			0xd4000001, // svc #0
			insnRet), word)
		runThreads(t, e)
		if woken := joinThread(t, e, waker); woken != 1 {
			t.Errorf("FUTEX_WAKE woke %d threads, want 1", woken)
		}
		if got := joinThread(t, e, h); got != 0 {
			t.Errorf("woken thread's wait = %d, want 0", int64(got))
		}
	})
}

// Sleeping threads wake in the order of their deadlines, whatever order they
// were created in, and without the host actually sleeping.
func TestSleepsAreOrdered(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		// x0 -> {timespec, rank, &counter}: sleep, then rank = ++counter.
		code := writeCode(t, e,
			0xaa0003e9, // mov x9, x0
			0xd2800001, // mov x1, #0
			0xd2800ca8, // mov x8, #101 (nanosleep)
			0xd4000001, // svc #0
			0xf9400d2a, // ldr x10, [x9, #24]
			0xb940014b, // ldr w11, [x10]
			0x1100056b, // add w11, w11, #1
			0xb900014b, // str w11, [x10]
			0xf900092b, // str x11, [x9, #16]
			insnRet)
		counter := e.Malloc(16)
		var args []uint64
		for _, d := range []time.Duration{time.Hour, time.Second, time.Minute} {
			a := e.Malloc(32)
			_ = e.WriteU64(a, uint64(d/time.Second))
			_ = e.WriteU64(a+24, counter)
			startThread(t, e, code, a)
			args = append(args, a)
		}
		start := time.Now()
		runThreads(t, e)
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("sleeping threads held the host for %s", d)
		}
		for i, want := range []uint64{3, 1, 2} {
			if rank, _ := e.ReadU64(args[i] + 16); rank != want {
				t.Errorf("thread %d woke as number %d, want %d", i, rank, want)
			}
		}
	})
}

// A pinned clock advances by what the calling thread sleeps, and Restore
// rewinds it. It used to stand still, so sleeping until a deadline never ended.
func TestPinnedClockCountsSleeps(t *testing.T) {
	const epoch = 1700000000
	for _, engine := range emu.Available() {
		t.Run(engine, func(t *testing.T) {
			e := bootWith(t, engine, func(c *Config) { c.Epoch = epoch })
			out := e.Malloc(16)
			now := func() uint64 {
				if _, err := e.CallSymbol("clock_gettime", 1, out); err != nil {
					t.Fatal(err)
				}
				v, _ := e.ReadU64(out)
				return v
			}
			snap, err := e.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			defer snap.Free()
			if got := now(); got != epoch {
				t.Errorf("clock = %d before any sleep", got)
			}
			if _, err := e.CallSymbol("nanosleep", writeTimespec(e, 3*time.Second), 0); err != nil {
				t.Fatal(err)
			}
			if got := now(); got != epoch+3 {
				t.Errorf("clock = %d after sleeping 3 s, want %d", got, epoch+3)
			}
			if err := e.Restore(snap); err != nil {
				t.Fatal(err)
			}
			if got := now(); got != epoch {
				t.Errorf("clock = %d after Restore, want %d", got, epoch)
			}
		})
	}
}
