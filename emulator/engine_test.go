//go:build unicorn || dynarmic

package emulator

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
)

// TestNativeSo loads the bundled example native.so on whichever CPU engine is
// compiled in (-tags unicorn / -tags dynarmic) and exercises calling exported
// functions, an imported bionic call, guest memory writes, Replace, and Unreplace.
func TestNativeSo(t *testing.T) {
	e, err := New(Config{
		SOPath:    "../examples/native/native.so",
		AssetRoot: "../assets",
	})
	if err != nil {
		t.Fatalf("boot: %v", err)
	}
	defer e.Close()

	if r, _ := e.CallSymbol("add", 2, 3); int32(r) != 5 {
		t.Fatalf("add(2,3) = %d, want 5", int32(r))
	}
	if r, _ := e.CallSymbol("fib", 20); r != 6765 {
		t.Fatalf("fib(20) = %d, want 6765", r)
	}
	p := e.WriteCStringAlloc("hello")
	if r, _ := e.CallSymbol("slen", p); int32(r) != 5 {
		t.Fatalf("slen(\"hello\") = %d, want 5", int32(r))
	}
	out := e.Malloc(4)
	if _, err := e.CallSymbol("sum_into", out, 20, 22); err != nil {
		t.Fatal(err)
	}
	if v, _ := e.ReadU32(out); v != 42 {
		t.Fatalf("sum_into -> *out = %d, want 42", v)
	}
	if err := e.ReplaceSymbol("add", func(h *Hook) uint64 { return h.Arg(0)*10 + h.Arg(1) }); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.CallSymbol("add", 2, 3); int32(r) != 23 {
		t.Fatalf("replaced add(2,3) = %d, want 23", int32(r))
	}
	if err := e.UnreplaceSymbol("add"); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.CallSymbol("add", 2, 3); int32(r) != 5 {
		t.Fatalf("unreplaced add(2,3) = %d, want 5", int32(r))
	}
	t.Logf("engine %s: add / fib / slen / sum_into / Replace / Unreplace all OK", e.Engine())
}

// TestSyscalls exercises the syscall table end-to-end via bionic uname() and readlink().
func TestSyscalls(t *testing.T) {
	e, err := New(Config{SOPath: "../examples/native/native.so", AssetRoot: "../assets"})
	if err != nil {
		t.Fatalf("boot: %v", err)
	}
	defer e.Close()

	if r, _ := e.CallSymbol("uname_machine_len"); int32(r) != 7 {
		t.Fatalf("uname_machine_len = %d, want 7", int32(r))
	}
	if r, _ := e.CallSymbol("readlink_exe_len"); int32(r) != 25 {
		t.Fatalf("readlink_exe_len = %d, want 25", int32(r))
	}
	t.Logf("engine %s: uname + readlink syscalls OK", e.Engine())
}

// TestJNI drives native.so's jni_probe across strings, object arrays, and exceptions.
func TestJNI(t *testing.T) {
	e, err := New(Config{SOPath: "../examples/native/native.so", AssetRoot: "../assets"})
	if err != nil {
		t.Fatalf("boot: %v", err)
	}
	defer e.Close()

	env := e.JNIEnv()
	r, err := e.CallSymbol("jni_probe", env)
	if err != nil {
		t.Fatal(err)
	}
	if int32(r) != 12 {
		t.Fatalf("jni_probe = %d, want 12", int32(r))
	}
	t.Logf("engine %s: JNI strings/object-arrays/exceptions OK", e.Engine())
}

// TestInlineHook installs an inline hook at add's entry that rewrites X1.
// Supported on interp and unicorn; on dynarmic HookAddr returns an error.
func TestInlineHook(t *testing.T) {
	e, err := New(Config{SOPath: "../examples/native/native.so", AssetRoot: "../assets"})
	if err != nil {
		t.Fatalf("boot: %v", err)
	}
	defer e.Close()

	if r, _ := e.CallSymbol("add", 2, 3); int32(r) != 5 {
		t.Fatalf("add(2,3) = %d, want 5", int32(r))
	}
	rm, err := e.HookSymbol("add", func(h *Hook) { h.SetArg(1, h.Arg(1)+100) })
	if !emu.HasCodeHooks(e.be) {
		if err == nil {
			t.Fatalf("expected HookAddr to error on %s engine", e.Engine())
		}
		t.Logf("engine %s: inline hooks correctly unsupported (%v)", e.Engine(), err)
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer rm()
	if r, _ := e.CallSymbol("add", 2, 3); int32(r) != 105 {
		t.Fatalf("add(2,3) with inline hook = %d, want 105", int32(r))
	}
	t.Logf("engine %s: inline hook rewrote arg OK", e.Engine())
}

// TestDebugger sets a breakpoint at add, scripts the console ("r" then "c"),
// and checks the prompt printed registers and the call still returned.
func TestDebugger(t *testing.T) {
	e, err := New(Config{SOPath: "../examples/native/native.so", AssetRoot: "../assets"})
	if err != nil {
		t.Fatalf("boot: %v", err)
	}
	defer e.Close()

	d, err := e.NewDebugger()
	if !emu.HasCodeHooks(e.be) {
		if err == nil {
			t.Fatalf("expected NewDebugger to error on %s engine", e.Engine())
		}
		t.Logf("engine %s: debugger correctly unsupported (%v)", e.Engine(), err)
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer d.Detach()

	var out bytes.Buffer
	d.Out = &out
	d.In = strings.NewReader("r\nc\n")
	if err := d.BreakSymbol("add"); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.CallSymbol("add", 2, 3); int32(r) != 5 {
		t.Fatalf("add(2,3) = %d, want 5", int32(r))
	}
	s := out.String()
	if !strings.Contains(s, "break @") || !strings.Contains(s, "X0 =0x") {
		t.Fatalf("debugger output missing breakpoint/regs:\n%s", s)
	}
	t.Logf("engine %s: debugger breakpoint + register dump OK", e.Engine())
}

func TestEngineSnapshotAndUnmappedFault(t *testing.T) {
	e, err := New(Config{SOPath: "../examples/native/native.so", AssetRoot: "../assets"})
	if err != nil {
		t.Fatalf("boot: %v", err)
	}
	defer e.Close()

	buf := e.Malloc(64)
	_ = e.WriteU64(buf, 0x123456789abcdef0)
	snap, err := e.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	defer snap.Free()

	_ = e.WriteU64(buf, 0xdeadbeef)
	extra := e.Malloc(4096)
	_ = e.WriteU64(extra, 0x99)
	if r, err := e.CallSymbol("fib", 20); err != nil || r != 6765 {
		t.Fatalf("fib(20) = %d, %v", r, err)
	}

	if err := e.Restore(snap); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if got, err := e.ReadU64(buf); err != nil || got != 0x123456789abcdef0 {
		t.Fatalf("buf after Restore = %#x, %v; want 0x123456789abcdef0", got, err)
	}
	if _, err := e.ReadU64(extra); err == nil {
		t.Fatalf("region mapped after snapshot remained readable after Restore on %s", e.Engine())
	}
	if r, err := e.CallSymbol("add", 19, 23); err != nil || int32(r) != 42 {
		t.Fatalf("add(19,23) after Restore = %d, %v; want 42", int32(r), err)
	}

	// VecReader must work across all engines.
	if vr, ok := e.be.(emu.VecReader); ok {
		if _, err := vr.ReadVecRegs(); err != nil {
			t.Fatalf("ReadVecRegs on %s: %v", e.Engine(), err)
		}
	} else {
		t.Errorf("engine %s does not implement emu.VecReader", e.Engine())
	}

	// Null-pointer write from guest code (`str xzr, [x0] ; ret` with x0=0) must
	// fault cleanly, never silently mapping page 0.
	code := e.Alloc(16, ProtRead|ProtWrite|ProtExec)
	_ = e.WriteBytes(code, []byte{0x1f, 0x00, 0x00, 0xf9, 0xc0, 0x03, 0x5f, 0xd6}) // str xzr, [x0] ; ret
	if _, err := e.CallFunc(code, 0); err == nil {
		t.Fatalf("engine %s silently allowed NULL pointer write!", e.Engine())
	}
	t.Logf("engine %s: fast Snapshot/Restore + VecReader + NULL-fault protection OK", e.Engine())
}

func BenchmarkEngineSnapshotRestore(b *testing.B) {
	e, err := New(Config{SOPath: "../examples/native/native.so", AssetRoot: "../assets"})
	if err != nil {
		b.Fatal(err)
	}
	defer e.Close()

	snap, err := e.Snapshot()
	if err != nil {
		b.Fatal(err)
	}
	defer snap.Free()

	addAddr, _ := e.Sym("add")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := e.Restore(snap); err != nil {
			b.Fatal(err)
		}
		if _, err := e.CallFunc(addAddr, 2, 3); err != nil {
			b.Fatal(err)
		}
	}
}
