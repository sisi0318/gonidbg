package emulator

import (
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

// Loading a library again repeats neither its initializers nor JNI_OnLoad, and
// one that failed to initialize keeps failing: the second attempt used to
// report success for a library that never got through its constructors.
func TestLoadLibraryTwice(t *testing.T) {
	const path = "../examples/native/native.so"
	e := bootWith(t, "interp", func(*Config) {})
	fib := mustSym(t, e, "fib")
	calls := 0
	rm, err := e.HookAddr(fib, func(h *Hook) { calls++; h.Return(0x10006) })
	if err != nil {
		t.Fatal(err)
	}
	defer rm()
	m := e.MainModule()
	m.init, m.Img.Exports["JNI_OnLoad"] = initState{done: true}, fib-m.Base
	for i := 0; i < 2; i++ {
		if again, err := e.LoadLibrary(path); err != nil || again != m {
			t.Fatalf("LoadLibrary: %v, %v", again, err)
		}
	}
	if calls != 1 {
		t.Errorf("JNI_OnLoad ran %d times", calls)
	}

	m.init, m.Img.Init = initState{}, writeCode(t, e, 0xd4200000)-m.Base // brk #0
	_, first := e.LoadLibrary(path)
	_, second := e.LoadLibrary(path)
	if first == nil || second == nil || first.Error() != second.Error() {
		t.Errorf("a failing initializer: first load %v, second load %v", first, second)
	}
}

// A library for another CPU is refused by name; its relocations used to be
// applied as if they were AArch64 ones.
func TestLoadRejectsOtherMachines(t *testing.T) {
	raw, err := os.ReadFile("../examples/native/native.so")
	if err != nil {
		t.Fatal(err)
	}
	raw = append([]byte(nil), raw...)
	binary.LittleEndian.PutUint16(raw[18:], 62) // e_machine = EM_X86_64
	e := bootWith(t, "interp", func(*Config) {})
	if _, err := e.LoadModuleBytes(raw, "x86.so"); err == nil || !strings.Contains(err.Error(), "AArch64") {
		t.Errorf("loading an x86-64 library: %v", err)
	}
}

func TestDlopenNoload(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		const rtldNow, rtldNoload = 2, 4
		name := e.WriteCStringAlloc("libz.so")
		open := func(flags uint64) uint64 {
			t.Helper()
			h, err := e.CallSymbol("dlopen", name, flags)
			if err != nil {
				t.Fatal(err)
			}
			return h
		}
		if h := open(rtldNow | rtldNoload); h != 0 || e.FindModule("libz.so") != nil {
			t.Errorf("RTLD_NOLOAD loaded the library (%#x)", h)
		}
		h := open(rtldNow)
		if again := open(rtldNow | rtldNoload); h == 0 || again != h {
			t.Errorf("RTLD_NOLOAD of a loaded library = %#x, want %#x", again, h)
		}
	})
}

// A BRK right after an SVC (compilers emit one after a call that does not
// return) used to make the syscall itself look like the trap.
func TestSyscallFollowedByTrap(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		_, err := e.CallFunc(writeCode(t, e,
			0xd2800060, // mov x0, #3
			0xd2800bc8, // mov x8, #94 (exit_group)
			0xd4000001, // svc #0
			0xd4200020, // brk #1
		))
		if exited, code := e.GuestExited(); err == nil || !exited || code != 3 {
			t.Errorf("exit_group(3); brk: exited = %v, code %d, %v", exited, code, err)
		}
	})
}

// [start, end) does not include end.
func TestHookRangeExcludesEnd(t *testing.T) {
	e := bootWith(t, "interp", func(*Config) {})
	add := mustSym(t, e, "add")
	var pcs []uint64
	rm, err := e.HookRange(add, add+4, func(_ *Hook, pc uint64) { pcs = append(pcs, pc) })
	if err != nil {
		t.Fatal(err)
	}
	defer rm()
	if _, err := e.CallSymbol("add", 1, 2); err != nil {
		t.Fatal(err)
	}
	if len(pcs) != 1 || pcs[0] != add {
		t.Errorf("HookRange(add, add+4) fired at %#x", pcs)
	}
}

// Nothing panics after Close.
func TestUseAfterClose(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		snap, err := e.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		snap.Free()
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := e.ReadBytes(0x1000, 4); err == nil {
			t.Error("ReadBytes succeeded")
		}
		if _, err := e.CallSymbol("add", 1, 2); err == nil {
			t.Error("CallSymbol succeeded")
		}
		if _, err := e.RunThreads(); err == nil {
			t.Error("RunThreads succeeded")
		}
		e.Free(e.Malloc(16))
		_ = e.WriteU32(0x1000, 1)
		_ = e.ReplaceSymbol("add", func(*Hook) uint64 { return 0 })
		_, _ = e.HookAddr(0x1000, func(*Hook) {})
		_, _ = e.CallNativeStatic("a/B", "f", "()V")
		if err := e.Close(); err != nil {
			t.Errorf("second Close: %v", err)
		}
	})
}
