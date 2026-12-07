// Engine and full-framework tests for the pure-Go interpreter. This file
// carries no build tag so `CGO_ENABLED=0 go test ./...` exercises the entire
// emulator stack — ELF linking, bionic syscalls, dynamic linker, JNI/DVM,
// hooks, disassembler, debugger, dirty-page snapshots, and concurrent pools —
// with zero external dependencies.
package emulator

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"

	"github.com/sisi0318/gonidbg/dvm"
)

func newInterp(t testing.TB) *Emulator {
	t.Helper()
	e, err := New(Config{
		SOPath: "../examples/native/native.so",
		// Leave AssetRoot empty to exercise automatic Locate("assets") resolution.
		Engine: "interp",
	})
	if err != nil {
		t.Fatalf("boot: %v", err)
	}
	if e.Engine() != "interp" {
		t.Fatalf("engine = %q, want interp", e.Engine())
	}
	return e
}

// assembleCode maps an executable scratch buffer and writes AArch64 words to it.
func assembleCode(t testing.TB, e *Emulator, insns ...uint32) uint64 {
	t.Helper()
	buf := make([]byte, len(insns)*4)
	for i, w := range insns {
		binary.LittleEndian.PutUint32(buf[i*4:], w)
	}
	code := e.Alloc(uint64(len(buf))+16, ProtRead|ProtWrite|ProtExec)
	if err := e.WriteBytes(code, buf); err != nil {
		t.Fatalf("assembleCode: %v", err)
	}
	return code
}

func TestInterpNativeSo(t *testing.T) {
	e := newInterp(t)
	defer e.Close()

	if r, err := e.CallSymbol("add", 2, 3); err != nil || int32(r) != 5 {
		t.Fatalf("add(2,3) = %d, %v; want 5", int32(r), err)
	}
	if r, err := e.CallSymbol("fib", 20); err != nil || r != 6765 {
		t.Fatalf("fib(20) = %d, %v; want 6765", r, err)
	}
	p := e.WriteCStringAlloc("hello")
	if r, err := e.CallSymbol("slen", p); err != nil || int32(r) != 5 {
		t.Fatalf("slen(\"hello\") = %d, %v; want 5", int32(r), err)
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
}

func TestInterpSyscalls(t *testing.T) {
	e := newInterp(t)
	defer e.Close()

	if r, err := e.CallSymbol("uname_machine_len"); err != nil || int32(r) != 7 {
		t.Fatalf("uname_machine_len = %d, %v; want 7", int32(r), err)
	}
	if r, err := e.CallSymbol("readlink_exe_len"); err != nil || int32(r) != 25 {
		t.Fatalf("readlink_exe_len = %d, %v; want 25", int32(r), err)
	}
}

func TestInterpJNI(t *testing.T) {
	e, err := New(Config{
		SOPath: "../examples/native/native.so", AssetRoot: "../assets",
		Engine: "interp", JNI: dvm.AbstractJni{},
	})
	if err != nil {
		t.Fatalf("boot: %v", err)
	}
	defer e.Close()
	if r, err := e.CallSymbol("jni_probe", e.JNIEnv()); err != nil || int32(r) != 12 {
		t.Fatalf("jni_probe = %d, %v; want 12", int32(r), err)
	}
}

func TestInterpInlineHook(t *testing.T) {
	e := newInterp(t)
	defer e.Close()

	if r, _ := e.CallSymbol("add", 2, 3); int32(r) != 5 {
		t.Fatalf("add(2,3) = %d, want 5", int32(r))
	}
	rm, err := e.HookSymbol("add", func(h *Hook) { h.SetArg(1, h.Arg(1)+100) })
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := e.CallSymbol("add", 2, 3); int32(r) != 105 {
		t.Fatalf("add(2,3) with inline hook = %d, want 105", int32(r))
	}
	rm()

	// Test Hook.Return short-circuiting a function at entry.
	rm2, err := e.HookSymbol("add", func(h *Hook) { h.Return(999) })
	if err != nil {
		t.Fatal(err)
	}
	defer rm2()
	if r, _ := e.CallSymbol("add", 2, 3); r != 999 {
		t.Fatalf("add(2,3) with Hook.Return = %d, want 999", r)
	}
}

func TestInterpSelfModifyingCode(t *testing.T) {
	e := newInterp(t)
	defer e.Close()

	addr, ok := e.Sym("add")
	if !ok {
		t.Fatal("symbol add not found")
	}
	if r, _ := e.CallSymbol("add", 2, 3); int32(r) != 5 {
		t.Fatalf("add(2,3) = %d, want 5", int32(r))
	}
	// mov w0, #77 ; ret
	if err := e.WriteBytes(addr, []byte{0xa0, 0x09, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6}); err != nil {
		t.Fatal(err)
	}
	if r, err := e.CallSymbol("add", 2, 3); err != nil || int32(r) != 77 {
		t.Fatalf("patched add(2,3) = %d, %v; want 77", int32(r), err)
	}
}

func TestInterpTraceAndDisasm(t *testing.T) {
	e := newInterp(t)
	defer e.Close()

	addAddr, _ := e.Sym("add")
	insns, err := e.Disasm(addAddr, 4)
	if err != nil || len(insns) != 4 {
		t.Fatalf("Disasm: len=%d, err=%v", len(insns), err)
	}
	if !strings.Contains(insns[0].Symbol, "native.so!add") {
		t.Errorf("Disasm symbol = %q, want native.so!add...", insns[0].Symbol)
	}

	var buf bytes.Buffer
	stop, err := e.TraceWith(&buf, TraceConfig{
		Disasm:   true,
		MaxInsns: 500,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.CallSymbol("fib", 8); err != nil {
		t.Fatal(err)
	}
	stop()
	s := buf.String()
	if strings.Count(s, "\n") < 10 || !strings.Contains(s, "ret") {
		t.Fatalf("TraceWith(Disasm=true) missing expected assembly lines:\n%s", s)
	}
}

func TestInterpDebugger(t *testing.T) {
	e := newInterp(t)
	defer e.Close()

	d, err := e.NewDebugger()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Detach()

	var out bytes.Buffer
	d.Out = &out
	d.In = strings.NewReader("u . 2\nr\nbt\nmaps\nc\n")
	if err := d.BreakSymbol("add"); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.CallSymbol("add", 2, 3); int32(r) != 5 {
		t.Fatalf("add(2,3) = %d, want 5", int32(r))
	}
	s := out.String()
	if !strings.Contains(s, "break @") || !strings.Contains(s, "X0 =0x") || !strings.Contains(s, "native.so") {
		t.Errorf("debugger output incomplete:\n%s", s)
	}
}

func TestInterpSnapshot(t *testing.T) {
	e := newInterp(t)
	defer e.Close()

	scratch := e.Malloc(64)
	_ = e.WriteU64(scratch, 0x1122334455667788)
	e.SetProperty("ro.snap.test", "before")

	snap, err := e.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Free()

	_ = e.WriteU64(scratch, 0xdeadbeefcafebabe)
	_ = e.Malloc(4096)
	e.SetProperty("ro.snap.test", "after")
	first, err := e.CallSymbol("fib", 20)
	if err != nil {
		t.Fatal(err)
	}

	if err := e.Restore(snap); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.ReadU64(scratch); got != 0x1122334455667788 {
		t.Fatalf("scratch after Restore = %#x, want 0x1122334455667788", got)
	}
	if v, ok := e.GetProperty("ro.snap.test"); !ok || v != "before" {
		t.Fatalf("property after Restore = %q (%v), want \"before\"", v, ok)
	}
	second, err := e.CallSymbol("fib", 20)
	if err != nil || first != second {
		t.Fatalf("fib(20) after Restore = %d (%v), want %d", second, err, first)
	}
}

// TestCallFuncStackSpill verifies AAPCS64 >8-argument calls (X0..X7 + stack).
func TestCallFuncStackSpill(t *testing.T) {
	e := newInterp(t)
	defer e.Close()

	// Sum 10 uint64 args: x0..x7 + [sp,#0] + [sp,#8], return in x0.
	fn := assembleCode(t, e,
		0x8b010000, // add x0, x0, x1
		0x8b020000, // add x0, x0, x2
		0x8b030000, // add x0, x0, x3
		0x8b040000, // add x0, x0, x4
		0x8b050000, // add x0, x0, x5
		0x8b060000, // add x0, x0, x6
		0x8b070000, // add x0, x0, x7
		0xf94003e9, // ldr x9, [sp, #0]
		0xf94007ea, // ldr x10, [sp, #8]
		0x8b090000, // add x0, x0, x9
		0x8b0a0000, // add x0, x0, x10
		0xd65f03c0, // ret
	)
	origSP, _ := e.be.RegRead(31) // RegSP check via Hook or CallFunc preservation
	_ = origSP
	ret, err := e.CallFunc(fn, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
	if err != nil || ret != 55 {
		t.Fatalf("10-arg CallFunc = %d, %v; want 55", ret, err)
	}
}

// TestDynamicLinkerAndProcMaps exercises dlopen (auto-loading bundled libz.so),
// dlsym, calling real AArch64 adler32 in libz.so, dladdr Dl_info resolution,
// ReplaceSymbol("dlopen") overriding hostDlopen, and /proc/self/maps formatting.
func TestDynamicLinkerAndProcMaps(t *testing.T) {
	e := newInterp(t)
	defer e.Close()

	dlopenAddr, ok := e.Sym("dlopen")
	if !ok {
		t.Fatal("dlopen not in symbol table")
	}
	dlsymAddr, _ := e.Sym("dlsym")
	dladdrAddr, _ := e.Sym("dladdr")

	// 1) dlopen("libz.so", RTLD_NOW=2) -> loads sdk23 libz.so on demand!
	libzStr := e.WriteCStringAlloc("libz.so")
	handle, err := e.CallFunc(dlopenAddr, libzStr, 2)
	if err != nil || handle == 0 {
		t.Fatalf("dlopen(\"libz.so\") = 0x%x, %v; want non-NULL", handle, err)
	}

	// 2) dlsym(handle, "adler32") -> invoke real AArch64 zlib adler32(1, "Wiki", 4) == 0x03da0195.
	adlerStr := e.WriteCStringAlloc("adler32")
	adlerFn, err := e.CallFunc(dlsymAddr, handle, adlerStr)
	if err != nil || adlerFn == 0 {
		t.Fatalf("dlsym(libz, \"adler32\") = 0x%x, %v", adlerFn, err)
	}
	wikiPtr := e.WriteScratch([]byte("Wiki"))
	sum, err := e.CallFunc(adlerFn, 1, wikiPtr, 4)
	if err != nil || uint32(sum) != 0x03da0195 {
		t.Fatalf("libz adler32(\"Wiki\") = 0x%x, %v; want 0x03da0195", uint32(sum), err)
	}

	// 3) dladdr(&add, &info) -> verify dli_fname, dli_fbase, dli_sname, dli_saddr.
	addAddr, _ := e.Sym("add")
	infoPtr := e.Malloc(32)
	okRet, err := e.CallFunc(dladdrAddr, addAddr+4, infoPtr)
	if err != nil || okRet != 1 {
		t.Fatalf("dladdr = %d, %v; want 1", okRet, err)
	}
	fnamePtr, _ := e.ReadU64(infoPtr + 0x00)
	fbase, _ := e.ReadU64(infoPtr + 0x08)
	snamePtr, _ := e.ReadU64(infoPtr + 0x10)
	saddr, _ := e.ReadU64(infoPtr + 0x18)
	fname, _ := e.ReadCStr(fnamePtr)
	sname, _ := e.ReadCStr(snamePtr)
	if fbase != e.MainModule().Base || sname != "add" || saddr != addAddr || !strings.HasSuffix(fname, "native.so") {
		t.Fatalf("dladdr Dl_info mismatch: fname=%q fbase=0x%x sname=%q saddr=0x%x", fname, fbase, sname, saddr)
	}

	// 4) ReplaceSymbol("dlopen") must intercept the canonical host stub, and
	//    UnreplaceSymbol("dlopen") must restore hostDlopen.
	if err := e.ReplaceSymbol("dlopen", func(h *Hook) uint64 { return 0xdeadbeef }); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.CallFunc(dlopenAddr, libzStr, 2); r != 0xdeadbeef {
		t.Fatalf("replaced dlopen = 0x%x, want 0xdeadbeef", r)
	}
	if err := e.UnreplaceSymbol("dlopen"); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.CallFunc(dlopenAddr, libzStr, 2); r != handle {
		t.Fatalf("unreplaced dlopen = 0x%x, want 0x%x", r, handle)
	}

	// 5) /proc/self/maps must list native.so, libz.so, libc.so, and [stack].
	mapsData, err := e.fs.Read("/proc/self/maps")
	if err != nil {
		t.Fatal(err)
	}
	mapsStr := string(mapsData)
	for _, want := range []string{"native.so", "libz.so", "libc.so", "[stack]"} {
		if !strings.Contains(mapsStr, want) {
			t.Errorf("/proc/self/maps missing %q:\n%s", want, mapsStr)
		}
	}
}

type richTestJni struct {
	dvm.AbstractJni
}

func (richTestJni) CallStaticDoubleMethodV(_ *dvm.VM, _ *dvm.Class, sig string, _ *dvm.VaList) float64 {
	if sig == "com/example/Math->pi()D" {
		return 3.141592653589793
	}
	return 0
}

// TestJNIExpandedSurface tests primitive int[] array region/elements, Direct
// ByteBuffer slots (229..231), AAPCS64 D0 double return values, and automatic
// Java_<pkg>_<cls>_<method> native symbol resolution.
func TestJNIExpandedSurface(t *testing.T) {
	e, err := New(Config{
		SOPath: "../examples/native/native.so",
		Engine: "interp",
		JNI:    richTestJni{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()

	env := e.JNIEnv()
	envTable, _ := e.ReadU64(env)
	slot := func(idx int) uint64 {
		fn, _ := e.ReadU64(envTable + uint64(idx)*8)
		return fn
	}

	// 1) NewIntArray(3) [179] -> SetIntArrayRegion [211] -> GetIntArrayElements [187] -> mutate -> ReleaseIntArrayElements(0) [195]
	const (
		slotNewIntArray             = 179
		slotGetIntArrayElements     = 187
		slotReleaseIntArrayElements = 195
		slotSetIntArrayRegion       = 211
		slotCallStaticDoubleMethod  = 138
	)
	arrRef, err := e.CallFunc(slot(slotNewIntArray), env, 3)
	if err != nil || arrRef == 0 {
		t.Fatalf("NewIntArray = 0x%x, %v", arrRef, err)
	}
	srcBuf := e.Malloc(12)
	_ = e.WriteU32(srcBuf+0, 10)
	_ = e.WriteU32(srcBuf+4, 20)
	_ = e.WriteU32(srcBuf+8, 30)
	_, _ = e.CallFunc(slot(slotSetIntArrayRegion), env, arrRef, 0, 3, srcBuf)

	elemsPtr, _ := e.CallFunc(slot(slotGetIntArrayElements), env, arrRef, 0)
	if v1, _ := e.ReadU32(elemsPtr + 4); v1 != 20 {
		t.Fatalf("GetIntArrayElements[1] = %d, want 20", v1)
	}
	_ = e.WriteU32(elemsPtr+4, 222)
	_, _ = e.CallFunc(slot(slotReleaseIntArrayElements), env, arrRef, elemsPtr, 0) // mode 0 commits back
	ints := e.VM().Deref(dvm.Ref(int32(arrRef))).Value.([]int32)
	if ints[0] != 10 || ints[1] != 222 || ints[2] != 30 {
		t.Fatalf("committed int[] = %v, want [10 222 30]", ints)
	}

	// 2) Direct ByteBuffer round-trip (slots 229, 230, 231).
	rawMem := e.Malloc(128)
	bbRef, err := e.CallFunc(slot(jniNewDirectByteBuffer), env, rawMem, 128)
	if err != nil || bbRef == 0 {
		t.Fatalf("NewDirectByteBuffer = 0x%x, %v", bbRef, err)
	}
	gotAddr, _ := e.CallFunc(slot(jniGetDirectBufferAddr), env, bbRef)
	gotCap, _ := e.CallFunc(slot(jniGetDirectBufferCap), env, bbRef)
	if gotAddr != rawMem || gotCap != 128 {
		t.Fatalf("DirectBuffer = (0x%x, %d), want (0x%x, 128)", gotAddr, gotCap, rawMem)
	}

	// 3) CallStaticDoubleMethodV must return IEEE-754 bits in D0 (verified by guest `fmov x0, d0 ; ret`).
	clsName := e.WriteCStringAlloc("com/example/Math")
	jcls, _ := e.CallFunc(slot(jniFindClass), env, clsName)
	mName := e.WriteCStringAlloc("pi")
	mSig := e.WriteCStringAlloc("()D")
	mid, _ := e.CallFunc(slot(jniGetStaticMethodID), env, jcls, mName, mSig)

	// Guest stub:
	//   stp x29, x30, [sp, #-16]!
	//   blr x3            (calls CallStaticDoubleMethod(env=x0, cls=x1, mid=x2))
	//   fmov x0, d0
	//   ldp x29, x30, [sp], #16
	//   ret
	caller := assembleCode(t, e,
		0xa9bf7bfd, // stp x29, x30, [sp, #-16]!
		0xd63f0060, // blr x3
		0x9e660000, // fmov x0, d0
		0xa8c17bfd, // ldp x29, x30, [sp], #16
		0xd65f03c0, // ret
	)
	dBits, err := e.CallFunc(caller, env, jcls, mid, slot(slotCallStaticDoubleMethod))
	if err != nil || math.Float64frombits(dBits) != 3.141592653589793 {
		t.Fatalf("CallStaticDoubleMethod D0 = %v (0x%x), err=%v; want pi", math.Float64frombits(dBits), dBits, err)
	}

	// 4) Exported Java_<pkg>_<cls>_<method> automatic resolution without RegisterNatives.
	//    Java_com_example_Calc_mulAdd(JNIEnv* x0, jclass x1, jint x2, jint x3) -> x2*10 + x3
	jniFn := assembleCode(t, e,
		0x52800149, // mov w9, #10
		0x1b090c40, // madd w0, w2, w9, w3
		0xd65f03c0, // ret
	)
	e.syms["Java_com_example_Calc_mulAdd"] = jniFn
	if !e.HasNativeMethod("com/example/Calc", "mulAdd", "(II)I") {
		t.Fatal("HasNativeMethod failed to resolve Java_com_example_Calc_mulAdd")
	}
	res, err := e.CallNativeStatic("com/example/Calc", "mulAdd", "(II)I", ArgInt(4), ArgInt(7))
	if err != nil || int32(res) != 47 {
		t.Fatalf("CallNativeStatic(Java_*) = %d, %v; want 47", int32(res), err)
	}
}

func TestPoolConcurrencyAndIsolation(t *testing.T) {
	pool, err := NewPool(4, Config{
		SOPath: "../examples/native/native.so",
		Engine: "interp",
	}, func(e *Emulator) error {
		e.SetProperty("ro.pool.ready", "1")
		return nil
	})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer pool.Close()

	const tasks = 64
	var wg sync.WaitGroup
	errs := make(chan error, tasks)
	for i := 0; i < tasks; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := pool.Do(context.Background(), func(e *Emulator) error {
				if v, ok := e.GetProperty("ro.pool.ready"); !ok || v != "1" {
					return fmt.Errorf("init property lost: %q (%v)", v, ok)
				}
				// Pollute state inside this call; Restore must clean it before next lease.
				e.SetProperty("ro.pool.ready", "polluted")
				ptr := e.Malloc(64)
				_ = e.WriteU32(ptr, uint32(i))
				got, err := e.CallSymbol("add", uint64(i), 100)
				if err != nil {
					return err
				}
				if got != uint64(i+100) {
					return fmt.Errorf("add(%d, 100) = %d, want %d", i, got, i+100)
				}
				return nil
			})
			if err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	st := pool.Stats()
	if st.Calls != tasks || st.Errors != 0 || st.Available != 4 {
		t.Fatalf("unexpected PoolStats: %+v", st)
	}
}

func BenchmarkSnapshotRestore(b *testing.B) {
	e := newInterp(b)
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

func BenchmarkPoolDo(b *testing.B) {
	pool, err := NewPool(4, Config{
		SOPath: "../examples/native/native.so",
		Engine: "interp",
	}, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer pool.Close()

	ctx := context.Background()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := pool.Do(ctx, func(e *Emulator) error {
				_, err := e.CallSymbol("add", 2, 3)
				return err
			}); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// TestAndroidLogcatStraceJNITraceAndScratchReuse verifies real AArch64 liblog
// formatting via bionic vsnprintf -> Logcat callback, structured Strace and
// JNITrace writers, and zero-leak JNI GetStringUTFChars/ReleaseStringUTFChars
// arena reuse across 1,000 iterations.
func TestAndroidLogcatStraceJNITraceAndScratchReuse(t *testing.T) {
	var straceBuf, jniBuf bytes.Buffer
	var logs []string

	e, err := New(Config{
		SOPath:   "../examples/native/native.so",
		Engine:   "interp",
		Strace:   &straceBuf,
		JNITrace: &jniBuf,
		Logcat: func(prio int, tag, msg string) {
			logs = append(logs, fmt.Sprintf("%d:%s:%s", prio, tag, msg))
		},
	})
	if err != nil {
		t.Fatalf("boot: %v", err)
	}
	defer e.Close()

	// 1) Load bundled liblog.so (which auto-loads libc++.so) and call real
	//    __android_log_print(ANDROID_LOG_INFO=4, "SecSDK", "code=%d msg=%s", 200, "ok").
	logMod, err := e.LoadLibrary("../assets/android/sdk23/lib64/liblog.so")
	if err != nil {
		t.Fatalf("LoadLibrary(liblog.so): %v", err)
	}
	logPrint, ok := logMod.Sym("__android_log_print")
	if !ok {
		t.Fatal("__android_log_print not exported by liblog.so")
	}
	tagPtr := e.WriteCStringAlloc("SecSDK")
	fmtPtr := e.WriteCStringAlloc("code=%d msg=%s")
	okPtr := e.WriteCStringAlloc("ok")
	ret, err := e.CallFunc(logPrint, 4, tagPtr, fmtPtr, 200, okPtr)
	if err != nil {
		t.Fatalf("__android_log_print: %v", err)
	}
	if int32(ret) <= 0 {
		t.Fatalf("__android_log_print returned %d, want positive byte count", int32(ret))
	}
	if len(logs) != 1 || logs[0] != "4:SecSDK:code=200 msg=ok" {
		t.Fatalf("captured logcat = %v, want [\"4:SecSDK:code=200 msg=ok\"]", logs)
	}

	// 2) Exercise Strace and JNITrace on native.so functions.
	if _, err := e.CallSymbol("readlink_exe_len"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.CallSymbol("jni_probe", e.JNIEnv()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(straceBuf.String(), `readlinkat(`) || !strings.Contains(straceBuf.String(), `"/proc/self/exe"`) {
		t.Errorf("Strace missing decoded readlinkat:\n%s", straceBuf.String())
	}
	if !strings.Contains(jniBuf.String(), `NewStringUTF`) || !strings.Contains(jniBuf.String(), `"hello"`) {
		t.Errorf("JNITrace missing decoded string return:\n%s", jniBuf.String())
	}

	// 3) 1,000 iterations of GetStringUTFChars + ReleaseStringUTFChars must reuse
	//    the freed scratch page and never grow mmapTop.
	env := e.JNIEnv()
	envTable, _ := e.ReadU64(env)
	getUTF, _ := e.ReadU64(envTable + uint64(jniGetStringUTFChars)*8)
	relUTF, _ := e.ReadU64(envTable + uint64(jniReleaseStringUTFChrs)*8)
	jstr := uint64(dvm.NewString(e.VM(), "reusable-scratch-string"))

	// Prime one page, release it, then record mmapTop.
	p0, _ := e.CallFunc(getUTF, env, jstr, 0)
	_, _ = e.CallFunc(relUTF, env, jstr, p0)
	topBefore := e.mem.MmapTop()

	for i := 0; i < 1000; i++ {
		p, err := e.CallFunc(getUTF, env, jstr, 0)
		if err != nil || p == 0 {
			t.Fatalf("iter %d GetStringUTFChars = 0x%x, %v", i, p, err)
		}
		_, _ = e.CallFunc(relUTF, env, jstr, p)
	}
	if topAfter := e.mem.MmapTop(); topAfter != topBefore {
		t.Fatalf("mmapTop leaked across 1,000 Get/ReleaseStringUTFChars calls: 0x%x -> 0x%x", topBefore, topAfter)
	}
}
