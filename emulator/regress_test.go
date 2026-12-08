// Regression tests for defects found in the December 2026 audit. Each test
// states the behaviour that used to be wrong.
package emulator

import (
	"bytes"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
)

// onEachEngine runs fn against a fresh emulator on every CPU engine compiled
// into the test binary (always interp; unicorn / dynarmic with their build tags).
func onEachEngine(t *testing.T, fn func(t *testing.T, e *Emulator)) {
	t.Helper()
	engines := emu.Available()
	if len(engines) == 0 {
		t.Fatal("no CPU engine compiled in")
	}
	for _, name := range engines {
		t.Run(name, func(t *testing.T) {
			e, err := New(Config{
				SOPath:    "../examples/native/native.so",
				AssetRoot: "../assets",
				Engine:    name,
			})
			if err != nil {
				t.Fatalf("boot: %v", err)
			}
			t.Cleanup(func() { _ = e.Close() })
			fn(t, e)
		})
	}
}

// A host callback that calls back into guest code must not disturb the outer
// call. It used to leave PC on the return sentinel, so the outer call ended as
// soon as the callback returned and reported whatever was in X0 with a nil
// error.
func TestNestedCallFromHostCallback(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		var nestedRet uint64
		var nestedErr error
		if err := e.ReplaceSymbol("uname", func(h *Hook) uint64 {
			em := h.Emu()
			// struct utsname.machine is the fifth 65-byte field.
			_ = em.WriteBytes(h.Arg(0)+65*4, []byte("aarch64\x00"))
			nestedRet, nestedErr = em.CallSymbol("add", 2, 3)
			return 0
		}); err != nil {
			t.Fatal(err)
		}
		got, err := e.CallSymbol("uname_machine_len")
		if err != nil {
			t.Fatalf("outer call: %v", err)
		}
		if nestedErr != nil || nestedRet != 5 {
			t.Errorf("nested add(2,3) = %d, %v; want 5, nil", nestedRet, nestedErr)
		}
		if got != 7 {
			t.Errorf("uname_machine_len() = %d after a nested call in its uname hook; want 7", int64(got))
		}
	})
}

// calloc() must return zeroed memory even when it reuses a block that was
// freed dirty. bionic's jemalloc purges freed runs with madvise(MADV_DONTNEED)
// and trusts the kernel to have zeroed them; madvise used to be a no-op.
func TestCallocAfterFreeIsZero(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		mustCall := func(name string, args ...uint64) uint64 {
			t.Helper()
			r, err := e.CallSymbol(name, args...)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return r
		}
		for _, n := range []uint64{64 << 10, 256 << 10, 1 << 20} {
			p := mustCall("malloc", n)
			if err := e.WriteBytes(p, bytes.Repeat([]byte{0xAA}, int(n))); err != nil {
				t.Fatal(err)
			}
			mustCall("free", p)
			q := mustCall("calloc", 1, n)
			got, err := e.ReadBytes(q, n)
			if err != nil {
				t.Fatal(err)
			}
			if dirty := len(got) - bytes.Count(got, []byte{0}); dirty != 0 {
				t.Errorf("calloc(1, %d) reused 0x%x with %d non-zero bytes", n, q, dirty)
			}
		}
	})
}
