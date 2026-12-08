// Regression tests for defects found in the December 2026 audit. Each test
// states the behaviour that used to be wrong.
package emulator

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sisi0318/gonidbg/dvm"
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

// argRecorder is a JNI handler that keeps the argument list of the last
// CallIntMethod* upcall.
type argRecorder struct {
	dvm.AbstractJni
	sig  string
	args *dvm.VaList
}

func (r *argRecorder) CallIntMethodV(vm *dvm.VM, obj *dvm.Object, sig string, a *dvm.VaList) int32 {
	r.sig, r.args = sig, a
	return 1
}

// writeCode places AArch64 instruction words in a fresh executable page.
func writeCode(t *testing.T, e *Emulator, words ...uint32) uint64 {
	t.Helper()
	buf := make([]byte, 4*len(words))
	for i, w := range words {
		binary.LittleEndian.PutUint32(buf[4*i:], w)
	}
	addr := e.Alloc(0x1000, ProtAll)
	if err := e.WriteBytes(addr, buf); err != nil {
		t.Fatal(err)
	}
	return addr
}

// jniTailCall assembles `f(env, ...)` that runs pre and then tail-calls slot of
// the JNIEnv function table, leaving every argument register as it found it:
//
//	ldr x8, [x0] ; ldr x8, [x8, #slot*8] ; <pre> ; br x8
func jniTailCall(t *testing.T, e *Emulator, slot uint32, pre ...uint32) uint64 {
	words := []uint32{0xf9400008, 0xf9400108 | slot<<10}
	words = append(words, pre...)
	return writeCode(t, e, append(words, 0xd61f0100)...)
}

// Floating-point arguments of a Java upcall live in D0..D7 (or the va_list's
// vector save area), not in the integer registers. They used to be decoded
// from the integer registers only, so a (DI) method saw garbage for the double
// and the wrong register for the int.
func TestJNICallFloatingPointArgs(t *testing.T) {
	const (
		fmovD0 = 0x1e609000 // fmov d0, #2.5
		fmovD1 = 0x1e6f1001 // fmov d1, #1.5
		long   = 0x1122334455
	)
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		rec := &argRecorder{}
		e.vm.SetJni(rec)
		env := e.JNIEnv()
		cls := e.vm.ResolveClass("com/x/T")
		obj := uint64(e.vm.NewObject(cls, nil))
		method := func(sig string) uint64 {
			m := cls.MethodID(e.vm, "f", sig, false)
			e.methods[m.ID] = &methodRef{cls: cls, m: m}
			return uint64(m.ID)
		}
		call := func(fn uint64, args ...uint64) *dvm.VaList {
			t.Helper()
			rec.args = nil
			if _, err := e.CallFunc(fn, args...); err != nil {
				t.Fatal(err)
			}
			if rec.args == nil {
				t.Fatal("CallIntMethod never reached the JNI handler")
			}
			return rec.args
		}
		checkMixed := func(a *dvm.VaList) {
			t.Helper()
			if d, i, f, j := a.GetDoubleArg(0), a.GetIntArg(1), a.GetFloatArg(2), a.GetLongArg(3); d != 2.5 || i != 7 || f != 1.5 || j != long {
				t.Errorf("(DIFJ) decoded as %v, %d, %v, %#x; want 2.5, 7, 1.5, %#x", d, i, f, j, int64(long))
			}
		}

		t.Run("variadic", func(t *testing.T) {
			fn := jniTailCall(t, e, 49, fmovD0, fmovD1) // CallIntMethod
			checkMixed(call(fn, env, obj, method("(DIFJ)I"), 7, long))
		})
		t.Run("variadic stack spill", func(t *testing.T) {
			// Five ints fit X3..X7; the sixth and seventh are on the stack. The
			// double in between must not consume an integer slot.
			fn := jniTailCall(t, e, 49, fmovD0)
			a := call(fn, env, obj, method("(IIIDIIII)I"), 1, 2, 3, 4, 5, 6, 7)
			want := []int32{1, 2, 3, 0, 4, 5, 6, 7}
			for i, w := range want {
				if i == 3 {
					if d := a.GetDoubleArg(3); d != 2.5 {
						t.Errorf("arg 3 = %v, want 2.5", d)
					}
					continue
				}
				if g := a.GetIntArg(i); g != w {
					t.Errorf("arg %d = %d, want %d", i, g, w)
				}
			}
		})
		t.Run("va_list", func(t *testing.T) {
			// va_list as va_start leaves it after the three named arguments:
			// X3..X7 in the general save area, D0.. in the vector save area.
			area := e.Malloc(0x200)
			gr, vr, stack := area, area+0x40, area+0x100
			put := func(addr, v uint64) { _ = e.WriteU64(addr, v) }
			for i, v := range []uint64{7, long, 8, 9, 10} { // X3..X7
				put(gr+uint64(3+i)*8, v)
			}
			put(vr, math.Float64bits(2.5))
			put(vr+16, math.Float64bits(1.5))
			put(stack, 11) // sixth integer argument
			va := area + 0x180
			put(va, stack)
			put(va+8, gr+64)
			put(va+16, vr+128)
			_ = e.WriteU32(va+24, uint32(0x100000000-(8-3)*8)) // __gr_offs = -40
			_ = e.WriteU32(va+28, uint32(0x100000000-128))     // __vr_offs = -128
			fn := jniTailCall(t, e, 50)                        // CallIntMethodV
			a := call(fn, env, obj, method("(DIFJIIII)I"), va)
			checkMixed(a)
			for i, w := range []int32{8, 9, 10, 11} {
				if g := a.GetIntArg(4 + i); g != w {
					t.Errorf("arg %d = %d, want %d", 4+i, g, w)
				}
			}
		})
		t.Run("jvalue array", func(t *testing.T) {
			arr := e.Malloc(64)
			_ = e.WriteU64(arr, math.Float64bits(2.5))
			_ = e.WriteU64(arr+8, 7)
			_ = e.WriteU64(arr+16, uint64(math.Float32bits(1.5)))
			_ = e.WriteU64(arr+24, long)
			fn := jniTailCall(t, e, 51) // CallIntMethodA
			checkMixed(call(fn, env, obj, method("(DIFJ)I"), arr))
		})
	})
}

func TestJNIParamKinds(t *testing.T) {
	for sig, want := range map[string]string{
		"()V":                         "",
		"(I)V":                        "I",
		"(DIFJ)I":                     "DIFJ",
		"(Ljava/lang/String;[B[[DZ)V": "L[[Z",
		"([Ljava/lang/Object;I)V":     "[I",
	} {
		got, ok := jniParamKinds(sig)
		if !ok || string(got) != want {
			t.Errorf("jniParamKinds(%q) = %q, %v; want %q", sig, got, ok, want)
		}
	}
	for _, bad := range []string{"", "I", "(I", "(Ljava/lang/String)V", "(Q)V", "(["} {
		if _, ok := jniParamKinds(bad); ok {
			t.Errorf("jniParamKinds(%q) accepted a malformed descriptor", bad)
		}
	}
}

// Restore must forget a library that was loaded after the snapshot. Guest
// memory is rewound, so a module left in the table had symbols pointing at
// pages that no longer existed (interp) or kept its mutated data (unicorn).
func TestRestoreForgetsModulesLoadedAfterSnapshot(t *testing.T) {
	raw, err := os.ReadFile("../examples/native/native.so")
	if err != nil {
		t.Fatal(err)
	}
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		snap, err := e.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		defer snap.Free()
		before := len(e.Modules())

		for round := 0; round < 3; round++ {
			m, err := e.LoadModuleBytes(raw, "libsecond.so")
			if err != nil {
				t.Fatalf("round %d: load: %v", round, err)
			}
			addr, ok := m.Sym("add")
			if !ok {
				t.Fatal("libsecond.so has no add")
			}
			if r, err := e.CallFunc(addr, 2, 3); err != nil || r != 5 {
				t.Fatalf("round %d: add in late module = %d, %v", round, r, err)
			}
			if err := e.Restore(snap); err != nil {
				t.Fatal(err)
			}
			if e.FindModule("libsecond.so") != nil || len(e.Modules()) != before {
				t.Fatalf("round %d: %d modules after Restore, want %d (libsecond.so forgotten)",
					round, len(e.Modules()), before)
			}
			if r, err := e.CallSymbol("add", 20, 22); err != nil || r != 42 {
				t.Fatalf("round %d: add in the original module = %d, %v", round, r, err)
			}
		}
	})
}

// The program break must be able to grow again after it shrank. The pages
// above a lowered break stayed mapped, so the next growth failed on the
// overlap and sbrk() returned -1 from then on.
func TestBrkGrowsAfterShrinking(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		for _, inc := range []int64{0x3000, -0x2000, 0x2000, 0x8000} {
			r, err := e.CallSymbol("sbrk", uint64(inc))
			if err != nil {
				t.Fatal(err)
			}
			if r == ^uint64(0) {
				t.Fatalf("sbrk(%#x) failed", inc)
			}
		}
	})
}

// A library whose section header table was stripped (as packers do) must link
// and run like the original; it used to load with no exports and no
// relocations applied.
func TestLoadLibraryWithoutSectionHeaders(t *testing.T) {
	raw, err := os.ReadFile("../examples/native/native.so")
	if err != nil {
		t.Fatal(err)
	}
	stripped := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint64(stripped[0x28:], 0) // e_shoff
	binary.LittleEndian.PutUint16(stripped[0x3c:], 0) // e_shnum
	binary.LittleEndian.PutUint16(stripped[0x3e:], 0) // e_shstrndx
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		m, err := e.LoadModuleBytes(stripped, "stripped.so")
		if err != nil {
			t.Fatal(err)
		}
		// slen calls strlen through the PLT, so it only works if the JUMP_SLOT
		// relocation was found and applied.
		slen, ok := m.Sym("slen")
		if !ok {
			t.Fatalf("stripped.so exports %d symbols, slen not among them", len(m.Img.Exports))
		}
		if r, err := e.CallFunc(slen, e.WriteCStringAlloc("hello")); err != nil || r != 5 {
			t.Errorf("slen(\"hello\") in the stripped library = %d, %v; want 5", r, err)
		}
	})
}

// spinForever is `b .`: a guest that never returns and makes no syscalls, so
// nothing but an external stop ends it.
const spinForever = 0x14000000

// A guest call must be stoppable. There used to be no limit at all: a guest
// loop without syscalls held its goroutine (and its Pool worker) forever.
func TestCallTimeoutStopsRunawayGuest(t *testing.T) {
	for _, name := range emu.Available() {
		t.Run(name, func(t *testing.T) {
			e, err := New(Config{
				SOPath: "../examples/native/native.so", AssetRoot: "../assets",
				Engine: name, CallTimeout: 50 * time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			spin := writeCode(t, e, spinForever)

			start := time.Now()
			_, err = e.CallFunc(spin)
			if !errors.Is(err, ErrCallTimeout) {
				t.Fatalf("spinning call returned %v, want ErrCallTimeout", err)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("timeout took %s", d)
			}
			// The emulator is still usable, and a call that finishes in time is
			// not affected by the limit.
			if r, err := e.CallSymbol("add", 2, 3); err != nil || r != 5 {
				t.Errorf("add after a timed-out call = %d, %v", r, err)
			}
		})
	}
}

func TestCallFuncContextCancel(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		spin := writeCode(t, e, spinForever)
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		if _, err := e.CallFuncContext(ctx, spin); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("spinning call returned %v, want context.DeadlineExceeded", err)
		}
		// An already-finished context never starts the guest.
		if _, err := e.CallFuncContext(ctx, spin); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("call with a dead context returned %v", err)
		}
		if r, err := e.CallFuncContext(context.Background(), mustSym(t, e, "add"), 2, 3); err != nil || r != 5 {
			t.Errorf("add = %d, %v", r, err)
		}
	})
}

// The context given to Pool.Do bounds the guest call, not just the wait for a
// worker, and the worker is usable again afterwards.
func TestPoolContextBoundsGuestCall(t *testing.T) {
	p, err := NewPool(1, Config{SOPath: "../examples/native/native.so", AssetRoot: "../assets", Engine: "interp"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err = p.Do(ctx, func(e *Emulator) error {
		buf := make([]byte, 4)
		binary.LittleEndian.PutUint32(buf, spinForever)
		addr := e.Alloc(0x1000, ProtAll)
		if err := e.WriteBytes(addr, buf); err != nil {
			return err
		}
		_, err := e.CallFunc(addr)
		return err
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Do returned %v, want context.DeadlineExceeded", err)
	}
	err = p.Do(context.Background(), func(e *Emulator) error {
		r, err := e.CallSymbol("add", 2, 3)
		if err == nil && r != 5 {
			err = fmt.Errorf("add = %d", r)
		}
		return err
	})
	if err != nil {
		t.Errorf("worker after a cancelled call: %v", err)
	}
}

func mustSym(t *testing.T, e *Emulator, name string) uint64 {
	t.Helper()
	a, ok := e.Sym(name)
	if !ok {
		t.Fatalf("symbol %q not found", name)
	}
	return a
}

// Pool.Close must release goroutines blocked in Acquire. They used to wait
// forever: Close frees the workers instead of returning them to the channel.
func TestPoolCloseWakesBlockedAcquire(t *testing.T) {
	p, err := NewPool(1, Config{SOPath: "../examples/native/native.so", AssetRoot: "../assets", Engine: "interp"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := p.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	blocked := make(chan error, 1)
	go func() {
		_, err := p.Acquire(context.Background())
		blocked <- err
	}()
	time.Sleep(50 * time.Millisecond) // let it reach the select
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	lease.Release()
	select {
	case err := <-blocked:
		if err == nil {
			t.Error("Acquire on a closed pool returned a lease")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Acquire is still blocked after Pool.Close")
	}
	if _, err := p.Acquire(context.Background()); err == nil {
		t.Error("Acquire after Close succeeded")
	}
}

// A call that fails to return must not leave the stack pointer inside the
// callee's frames: every such failure used to lower the SP the next call
// started from, until the stack ran out.
func TestFailedCallRestoresSP(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		var entrySP []uint64
		rm, err := e.HookSymbol("add", func(h *Hook) { entrySP = append(entrySP, h.SP()) })
		if err != nil {
			t.Skipf("engine has no code hooks: %v", err)
		}
		defer rm()
		if _, err := e.CallSymbol("add", 1, 2); err != nil {
			t.Fatal(err)
		}
		// uname_machine_len has a 0x1b0-byte frame; derail it inside uname().
		rmFault, err := e.HookSymbol("uname", func(h *Hook) { h.SetPC(0x10) })
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			if _, err := e.CallSymbol("uname_machine_len"); err == nil {
				t.Fatal("derailed call reported success")
			}
		}
		rmFault()
		if _, err := e.CallSymbol("add", 1, 2); err != nil {
			t.Fatal(err)
		}
		if len(entrySP) != 2 || entrySP[0] != entrySP[1] {
			t.Errorf("SP at call entry was %#x before the failed calls and %#x after", entrySP[0], entrySP[len(entrySP)-1])
		}
	})
}

// A C string that ends on the last bytes of a mapping must be readable even
// though the page after it is unmapped.
func TestReadCStrAtEndOfMapping(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		var page uint64
		for i := 0; i < 64 && page == 0; i++ {
			p := e.Malloc(0x1000)
			if _, err := e.ReadBytes(p+0x1000, 1); err != nil {
				page = p
			}
		}
		if page == 0 {
			t.Skip("no page followed by unmapped memory")
		}
		for _, s := range []string{"abc", "", strings.Repeat("x", 300)} {
			at := page + 0x1000 - uint64(len(s)) - 1
			if err := e.WriteCString(at, s); err != nil {
				t.Fatal(err)
			}
			if got, err := e.ReadCStr(at); err != nil || got != s {
				t.Errorf("ReadCStr of %d bytes ending at the mapping's end = %d bytes, %v", len(s), len(got), err)
			}
		}
		// Unterminated before the unmapped page: return what is there.
		_ = e.WriteBytes(page+0x1000-4, []byte("wxyz"))
		if got, err := e.ReadCStr(page + 0x1000 - 4); err != nil || got != "wxyz" {
			t.Errorf("unterminated tail = %q, %v", got, err)
		}
		if _, err := e.ReadCStr(page + 0x1000); err == nil {
			t.Error("ReadCStr of unmapped memory succeeded")
		}
	})
}

// The mmap arena starts 512 MiB below the import-stub region and used not to
// know about it, so a reservation that reached it failed and a guest could not
// map more than 512 MiB in total.
func TestLargeMmapGoesAroundFixedRegions(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		const length, mapPrivateAnon = 640 << 20, 0x22
		r, err := e.CallSymbol("mmap", 0, length, 0 /* PROT_NONE */, mapPrivateAnon, ^uint64(0), 0)
		if err != nil {
			t.Fatal(err)
		}
		if r == ^uint64(0) {
			t.Fatal("mmap(640 MiB) = MAP_FAILED")
		}
		for _, fixed := range [][2]uint64{{stubBase, stubSize}, {stackBase, stackSize}, {tlsBase, tlsSize}} {
			if r < fixed[0]+fixed[1] && fixed[0] < r+length {
				t.Errorf("mapping [%#x, +%#x) overlaps the fixed region at %#x", r, uint64(length), fixed[0])
			}
		}
		// Stubs and stack still work: slen goes through the PLT into libc.
		if n, err := e.CallSymbol("slen", e.WriteCStringAlloc("still here")); err != nil || n != 10 {
			t.Errorf("slen after the large mapping = %d, %v", n, err)
		}
		if rc, err := e.CallSymbol("munmap", r, length); err != nil || rc != 0 {
			t.Errorf("munmap = %d, %v", rc, err)
		}
	})
}

// munmap over a range with a hole in it is legal and must unmap the pages
// that are mapped. The engines reject an unmap touching an unmapped page, so
// the range used to leave the allocator table while staying mapped.
func TestMunmapAcrossHole(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		const page, rw, mapPrivateAnon, mapFixed = 0x1000, 3, 0x22, 0x10
		call := func(name string, args ...uint64) uint64 {
			t.Helper()
			r, err := e.CallSymbol(name, args...)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return r
		}
		base := call("mmap", 0, 3*page, rw, mapPrivateAnon, ^uint64(0), 0)
		if base == ^uint64(0) {
			t.Fatal("mmap failed")
		}
		if err := e.WriteBytes(base, []byte{0xAA}); err != nil {
			t.Fatal(err)
		}
		if rc := call("munmap", base+page, page); rc != 0 { // punch the hole
			t.Fatalf("munmap(middle) = %d", rc)
		}
		if rc := call("munmap", base, 3*page); rc != 0 { // spans the hole
			t.Fatalf("munmap(all) = %d", rc)
		}
		for _, off := range []uint64{0, 2 * page} {
			if _, err := e.ReadBytes(base+off, 1); err == nil {
				t.Errorf("page at +%#x is still mapped after munmap", off)
			}
		}
		// The addresses are reusable, and what comes back is fresh memory.
		again := call("mmap", base, 3*page, rw, mapPrivateAnon|mapFixed, ^uint64(0), 0)
		if again != base {
			t.Fatalf("mmap(MAP_FIXED) over the freed range = %#x", again)
		}
		if b, err := e.ReadBytes(base, 1); err != nil || b[0] != 0 {
			t.Errorf("remapped page reads %v, %v; want 0", b, err)
		}
		// MAP_FIXED over a partly mapped range.
		call("munmap", base+page, page)
		if r := call("mmap", base, 3*page, rw, mapPrivateAnon|mapFixed, ^uint64(0), 0); r != base {
			t.Errorf("mmap(MAP_FIXED) over a range with a hole = %#x", r)
		}
	})
}

// Guest threads: every pthread_create must get its own handle (the 257th used
// to get the first one's), and a finished, joined thread must give its stack
// back (each used to keep 1 MiB of guest address space forever).
func TestThreadHandlesAndStackRelease(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		const threads = 300
		fib := mustSym(t, e, "fib")
		slot := e.Malloc(16)
		regionsBefore := len(e.mem.Regions())

		handles := make(map[uint64]bool, threads)
		var order []uint64
		for i := 0; i < threads; i++ {
			if rc, err := e.CallSymbol("pthread_create", slot, 0, fib, 10); err != nil || rc != 0 {
				t.Fatalf("pthread_create %d = %d, %v", i, rc, err)
			}
			h, _ := e.ReadU64(slot)
			if handles[h] {
				t.Fatalf("thread %d got handle %#x, which an earlier thread already has", i, h)
			}
			handles[h] = true
			order = append(order, h)
		}
		if _, err := e.RunThreads(); err != nil {
			t.Fatal(err)
		}
		if n := e.PendingThreads(); n != 0 {
			t.Fatalf("%d threads still pending after RunThreads", n)
		}
		for i, h := range order {
			if rc, err := e.CallSymbol("pthread_join", h, slot+8); err != nil || rc != 0 {
				t.Fatalf("pthread_join %d = %d, %v", i, rc, err)
			}
			if ret, _ := e.ReadU64(slot + 8); ret != 55 {
				t.Fatalf("thread %d returned %d, want fib(10) = 55", i, ret)
			}
		}
		if len(e.fibers) != 0 {
			t.Errorf("%d joined threads are still in the thread table", len(e.fibers))
		}
		if after := len(e.mem.Regions()); after != regionsBefore {
			t.Errorf("%d guest regions before the threads, %d after: their stacks were not released", regionsBefore, after)
		}
		// The emulator carries on normally on the main thread.
		if r, err := e.CallSymbol("add", 2, 3); err != nil || r != 5 {
			t.Errorf("add after RunThreads = %d, %v", r, err)
		}
	})
}

// A binary with no assets/ directory beside it must still boot: the sysroot is
// embedded and unpacked on demand. (Release binaries are single files, and the
// emulator used to fail on them with "load libc.so: ... no such file".)
func TestEmbeddedAssets(t *testing.T) {
	base := t.TempDir()
	dir, err := unpackAssets(base)
	if err != nil {
		t.Fatal(err)
	}
	if !hasSysroot(dir) {
		t.Fatalf("%s does not hold the sysroot", dir)
	}
	// Every embedded file is identical to the one in the repository.
	n := 0
	err = filepath.WalkDir("../assets/android", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel("../assets", p)
		want, _ := os.ReadFile(p)
		got, err := os.ReadFile(filepath.Join(dir, rel))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: unpacked copy differs (%v)", rel, err)
		}
		n++
		return nil
	})
	if err != nil || n == 0 {
		t.Fatalf("walked %d asset files: %v", n, err)
	}
	// A second call reuses the directory instead of unpacking again.
	if again, err := unpackAssets(base); err != nil || again != dir {
		t.Errorf("second unpack = %q, %v; want %q", again, err, dir)
	}
	if entries, _ := os.ReadDir(base); len(entries) != 1 {
		t.Errorf("%d entries left in the cache directory, want 1", len(entries))
	}

	e, err := New(Config{SOPath: "../examples/native/native.so", AssetRoot: dir, Engine: "interp"})
	if err != nil {
		t.Fatalf("boot from the unpacked assets: %v", err)
	}
	defer e.Close()
	if r, err := e.CallSymbol("slen", e.WriteCStringAlloc("embedded")); err != nil || r != 8 {
		t.Errorf("slen = %d, %v", r, err)
	}
}

// DeleteWeakGlobalRef (slot 227) was dispatched as a string-release call, which
// frees the buffer named by X2 — a register DeleteWeakGlobalRef does not use.
// A stale buffer pointer there got a live GetStringUTFChars buffer unmapped.
func TestDeleteWeakGlobalRefLeavesStringBuffersAlone(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		env := e.JNIEnv()
		str := uint64(dvm.NewString(e.vm, "still mapped"))
		chars, err := e.CallFunc(jniTailCall(t, e, 169), env, str, 0) // GetStringUTFChars
		if err != nil || chars == 0 {
			t.Fatalf("GetStringUTFChars = %#x, %v", chars, err)
		}
		// X2 still holds the buffer pointer, as it easily can in real code.
		if _, err := e.CallFunc(jniTailCall(t, e, 227), env, str, chars); err != nil {
			t.Fatal(err)
		}
		if got, err := e.ReadCStr(chars); err != nil || got != "still mapped" {
			t.Errorf("string buffer after DeleteWeakGlobalRef = %q, %v", got, err)
		}
		// ReleaseStringUTFChars is what frees it.
		if _, err := e.CallFunc(jniTailCall(t, e, 170), env, str, chars); err != nil {
			t.Fatal(err)
		}
		if _, err := e.ReadBytes(chars, 1); err == nil {
			t.Error("buffer still mapped after ReleaseStringUTFChars")
		}
	})
}

// When the emulator itself stops a call — a trap instruction, the syscall
// budget — the reason belongs in the returned error. It used to be printed to
// stdout while the error only said "stopped at ..., not the return sentinel".
func TestStopReasonIsInTheError(t *testing.T) {
	const brk = 0xd4200000 // brk #0
	e, err := New(Config{
		SOPath: "../examples/native/native.so", AssetRoot: "../assets", Engine: "interp",
		MaxSyscalls: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()

	if _, err := e.CallFunc(writeCode(t, e, brk)); err == nil || !strings.Contains(err.Error(), "non-syscall exception") {
		t.Errorf("call into a BRK returned %v, want the trap named", err)
	}
	// getpid in a loop: svc #0 with x8 = 172, forever.
	loop := writeCode(t, e,
		0xd2801588, // mov x8, #172 (getpid)
		0xd4000001, // svc #0
		0x17ffffff, // b .-4
	)
	if _, err := e.CallFunc(loop); err == nil || !strings.Contains(err.Error(), "MaxSyscalls") {
		t.Errorf("syscall loop returned %v, want the syscall budget named", err)
	}
	if r, err := e.CallSymbol("add", 2, 3); err != nil || r != 5 {
		t.Errorf("add afterwards = %d, %v", r, err)
	}
}

// A system library opened with dlopen() is still a system library: it used to
// be listed in /proc/self/maps under the application's own lib directory.
func TestDlopenedSystemLibraryPath(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		h, err := e.CallSymbol("dlopen", e.WriteCStringAlloc("libz.so"), 2)
		if err != nil || h == 0 {
			t.Fatalf("dlopen(libz.so) = %#x, %v", h, err)
		}
		maps := e.formatMaps()
		if !strings.Contains(maps, "/system/lib64/libz.so") {
			t.Errorf("/proc/self/maps does not list /system/lib64/libz.so")
		}
		if strings.Contains(maps, "/lib/arm64/libz.so") {
			t.Errorf("/proc/self/maps lists libz.so under the app's lib directory")
		}
	})
}
