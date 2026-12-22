// Tests that Restore, and with it a Pool lease, brings back everything the
// guest or the previous user of the emulator could have changed.
package emulator

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/internal/emu"
)

func takeSnapshot(t *testing.T, e *Emulator) *Snapshot {
	t.Helper()
	s, err := e.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Free)
	return s
}

func restore(t *testing.T, e *Emulator, s *Snapshot) {
	t.Helper()
	if err := e.Restore(s); err != nil {
		t.Fatal(err)
	}
}

// What one lease sets up must be gone in the next. Injected files, replacements
// of host-implemented functions, the class filter, hooks and log sinks all used
// to stay — a file injected for one request could be read while serving another.
func TestPoolLeasesDoNotLeak(t *testing.T) {
	for _, engine := range emu.Available() {
		t.Run(engine, func(t *testing.T) {
			var baseLogs int
			p, err := NewPool(1, Config{
				SOPath: "../examples/native/native.so", AssetRoot: "../assets", Engine: engine,
				Logcat: func(int, string, string) { baseLogs++ },
			}, func(e *Emulator) error {
				e.AddFile("/data/base.txt", []byte("base"))
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			log := func(e *Emulator) {
				_, _ = e.CallSymbol("__android_log_write", 4, e.WriteCStringAlloc("t"), e.WriteCStringAlloc("m"))
			}

			hooked, leaseLogs := 0, 0
			err = p.Do(context.Background(), func(e *Emulator) error {
				e.AddFile("/data/user.txt", []byte("request A"))
				e.AddFile("/data/base.txt", nil)
				_ = e.ReplaceSymbol("dlopen", func(*Hook) uint64 { return 0x1234 })
				_ = e.ReplaceSymbol("add", func(*Hook) uint64 { return 99 })
				e.SetFoundClassFilter([]string{"only/This"})
				e.SetLogcat(func(int, string, string) { leaseLogs++ })
				_, _ = e.HookSymbol("fib", func(*Hook) { hooked++ }) // (unsupported on dynarmic)
				_, _ = e.CallSymbol("fib", 1)
				if _, err := e.LoadLibrary("../assets/android/sdk23/lib64/liblog.so"); err != nil {
					return err
				}
				log(e)
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			hookedBefore := hooked
			if leaseLogs != 1 {
				t.Fatalf("the lease's own Logcat got %d messages, want 1", leaseLogs)
			}

			err = p.Do(context.Background(), func(e *Emulator) error {
				if b, err := e.fs.Read("/data/user.txt"); err == nil {
					t.Errorf("AddFile leaked: %q", b)
				}
				if b, err := e.fs.Read("/data/base.txt"); err != nil || string(b) != "base" {
					t.Errorf("file from initFn = %q, %v", b, err)
				}
				if r, _ := e.CallSymbol("dlopen", 0, 0); r != dlGlobalHandle {
					t.Errorf("ReplaceSymbol(dlopen) leaked: dlopen(NULL) = %#x", r)
				}
				if r, _ := e.CallSymbol("add", 1, 2); r != 3 {
					t.Errorf("ReplaceSymbol(add) leaked: add(1, 2) = %d", r)
				}
				if !e.classAllowed("some/Other") {
					t.Error("SetFoundClassFilter leaked")
				}
				_, _ = e.CallSymbol("fib", 1)
				if hooked != hookedBefore {
					t.Error("HookSymbol leaked")
				}
				if _, err := e.LoadLibrary("../assets/android/sdk23/lib64/liblog.so"); err != nil {
					return err
				}
				log(e)
				if leaseLogs != 1 || baseLogs != 1 {
					t.Errorf("SetLogcat leaked: old sink got %d messages, configured one %d", leaseLogs, baseLogs)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Replace and Unreplace after a snapshot are both undone by Restore. Only the
// trampoline bytes used to be: after Unreplace + Restore they came back without
// the Go function behind them, and calling the function executed a stray svc
// that returned -ENOSYS as if it were the result.
func TestRestoreRewindsReplace(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		add := func(want uint64, when string) {
			t.Helper()
			if r, err := e.CallSymbol("add", 2, 3); err != nil || r != want {
				t.Errorf("%s: add(2, 3) = %d, %v; want %d", when, int64(r), err, want)
			}
		}
		plain := takeSnapshot(t, e)
		_ = e.ReplaceSymbol("add", func(*Hook) uint64 { return 99 })
		replaced := takeSnapshot(t, e)
		add(99, "replaced")
		if err := e.UnreplaceSymbol("add"); err != nil {
			t.Fatal(err)
		}
		add(5, "unreplaced")
		restore(t, e, replaced)
		add(99, "restored to replaced")
		restore(t, e, plain)
		add(5, "restored to plain")
		restore(t, e, replaced)
		if err := e.UnreplaceSymbol("add"); err != nil {
			t.Errorf("Unreplace after Restore: %v", err)
		}
		add(5, "unreplaced after Restore")
	})
}

// Threads that exist at the snapshot — fresh, or suspended half way — are there
// again after every Restore. Restore used to drop them, so the first lease of a
// Pool worker had the library's background threads and later ones did not.
func TestSnapshotKeepsThreads(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		sem := e.Malloc(64)
		_, _ = e.CallSymbol("sem_init", sem, 0, 0)
		fresh := startThread(t, e, mustSym(t, e, "fib"), 10)
		snapFresh := takeSnapshot(t, e)
		runThreads(t, e)
		parked := startThread(t, e, mustSym(t, e, "sem_wait"), sem)
		runThreads(t, e) // fib has finished, sem_wait is suspended inside its futex call
		if n := e.PendingThreads(); n != 1 {
			t.Fatalf("%d threads pending, want the one in sem_wait", n)
		}
		snapParked := takeSnapshot(t, e)

		for round := 0; round < 3; round++ {
			restore(t, e, snapParked)
			if n := e.PendingThreads(); n != 1 {
				t.Fatalf("round %d: %d threads pending after Restore, want 1", round, n)
			}
			if _, err := e.CallSymbol("sem_post", sem); err != nil {
				t.Fatal(err)
			}
			if got := joinThread(t, e, parked); got != 0 {
				t.Errorf("round %d: resumed sem_wait returned %d", round, int64(got))
			}
			if got := joinThread(t, e, fresh); got != 55 {
				t.Errorf("round %d: thread that finished before the snapshot returned %d, want 55", round, got)
			}
			restore(t, e, snapFresh)
			if got := joinThread(t, e, fresh); got != 55 {
				t.Errorf("round %d: fresh thread returned %d, want 55", round, got)
			}
		}
		// A snapshot may be freed while threads restored from it live on.
		restore(t, e, snapParked)
		snapParked.Free()
		_, _ = e.CallSymbol("sem_post", sem)
		if got := joinThread(t, e, parked); got != 0 {
			t.Errorf("after Snapshot.Free: resumed sem_wait returned %d", int64(got))
		}
	})
}

// Two handles of one Java object stay the same object after Restore; they used
// to be restored as two separate copies.
func TestRestoreKeepsObjectIdentity(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		cls := e.vm.ResolveClass("a/B")
		o, elem := &dvm.Object{Class: cls, Value: []byte{1}}, &dvm.Object{Class: cls}
		o.SetField("self", o) // a cycle
		arr := e.vm.NewObject(e.vm.ResolveClass("[La/B;"), []*dvm.Object{elem, o})
		a, b, el := e.vm.Box(o), e.vm.Box(o), e.vm.Box(elem)
		s := takeSnapshot(t, e)
		e.vm.Deref(a).Value.([]byte)[0] = 2
		restore(t, e, s)

		same, err := e.CallFunc(jniTailCall(t, e, jniIsSameObject), e.JNIEnv(), uint64(a), uint64(b))
		if err != nil || same != 1 {
			t.Errorf("IsSameObject = %d, %v after Restore; want 1", same, err)
		}
		if got := e.vm.Deref(a).Value.([]byte)[0]; got != 1 {
			t.Errorf("payload = %d after Restore, want 1", got)
		}
		if self, _ := e.vm.Deref(a).Field("self"); self != any(e.vm.Deref(a)) {
			t.Error("the object's reference to itself points at another copy")
		}
		if v := e.vm.Deref(arr).Value.([]*dvm.Object); v[0] != e.vm.Deref(el) || v[1] != e.vm.Deref(a) {
			t.Error("array elements are no longer the objects their handles name")
		}
	})
}

// A library that unprotects its code, rewrites it and protects it again (a
// packer, typically) must find it unmodified after Restore. The engines that
// skip read-only memory when restoring used to miss this.
func TestRestoreRewindsPatchedCode(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		add := mustSym(t, e, "add")
		want, err := e.ReadBytes(add, 8)
		if err != nil {
			t.Fatal(err)
		}
		s := takeSnapshot(t, e)
		for round := 0; round < 2; round++ {
			patch := e.WriteScratch([]byte{0x20, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6}) // mov x0, #1 ; ret
			for _, c := range [][]uint64{
				{mustSym(t, e, "mprotect"), pageDown(add), 0x1000, ProtRead | ProtWrite},
				{mustSym(t, e, "memcpy"), add, patch, 8},
				{mustSym(t, e, "mprotect"), pageDown(add), 0x1000, ProtRead | ProtExec},
			} {
				if _, err := e.CallFunc(c[0], c[1:]...); err != nil {
					t.Fatal(err)
				}
			}
			if got, _ := e.ReadBytes(add, 8); string(got) == string(want) {
				t.Fatal("the guest failed to patch its code")
			}
			restore(t, e, s)
			if got, _ := e.ReadBytes(add, 8); string(got) != string(want) {
				t.Errorf("round %d: code is % x after Restore, want % x", round, got, want)
			}
			if r, err := e.CallSymbol("add", 2, 3); err != nil || r != 5 {
				t.Errorf("round %d: add(2, 3) = %d, %v", round, r, err)
			}
		}
	})
}

// Workers boot in parallel, but initFn never runs on two at once: it is a
// closure of the caller's, which need not expect that. (Run with -race.)
func TestNewPoolRunsInitFnSequentially(t *testing.T) {
	cfg := Config{SOPath: "../examples/native/native.so", AssetRoot: "../assets", Engine: "interp"}
	var seen []*Emulator
	p, err := NewPool(8, cfg, func(e *Emulator) error { seen = append(seen, e); return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if st := p.Stats(); len(seen) != 8 || st.Available != 8 {
		t.Errorf("initFn ran %d times, %d workers available", len(seen), st.Available)
	}

	// If one fails, all of them are closed and the error names it.
	seen = nil
	_, err = NewPool(4, cfg, func(e *Emulator) error {
		seen = append(seen, e)
		if len(seen) == 3 {
			return errors.New("no luck")
		}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "worker 2: no luck") {
		t.Errorf("NewPool with a failing initFn: %v", err)
	}
	for i, e := range seen {
		if !e.closed() {
			t.Errorf("worker %d was left open", i)
		}
	}
}
