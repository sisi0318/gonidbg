package emulator

import (
	"context"
	"errors"
	"math"
	"testing"

	"github.com/sisi0318/gonidbg/dvm"
)

// jniProgram assembles a native method `f(env, cls, ...)` that keeps env in X19
// and calls JNIEnv slots; see jniCall.
func jniProgram(t *testing.T, e *Emulator, body ...[]uint32) uint64 {
	words := []uint32{
		0xa9be7bfd, // stp x29, x30, [sp, #-32]!
		0xa90153f3, // stp x19, x20, [sp, #16]
		0xaa0003f3, // mov x19, x0
	}
	for _, b := range body {
		words = append(words, b...)
	}
	return writeCode(t, e, append(words,
		0xa94153f3, // ldp x19, x20, [sp, #16]
		0xa8c27bfd, // ldp x29, x30, [sp], #32
		insnRet)...)
}

// jniCall calls a JNIEnv slot with X0 = env and the other arguments as they are.
func jniCall(slot uint32) []uint32 {
	return []uint32{
		0xaa1303e0,            // mov x0, x19
		0xf9400268,            // ldr x8, [x19]
		0xf9400108 | slot<<10, // ldr x8, [x8, #slot*8]
		0xd63f0100,            // blr x8
	}
}

func movImm(reg uint32, v uint64) []uint32 {
	return []uint32{
		0xd2800000 | uint32(v&0xffff)<<5 | reg,     // movz
		0xf2a00000 | uint32(v>>16&0xffff)<<5 | reg, // movk, lsl #16
	}
}

func movReg(dst, src uint32) []uint32 { return []uint32{0xaa0003e0 | src<<16 | dst} }

// An exception thrown by a native method is reported by the call that ran it
// and is over with it. It used to be dropped — the call returned 0, nil — and
// to stay pending, so the next method started out with ExceptionCheck() true.
func TestNativeMethodThrows(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		cls := uint64(e.classRef("java/lang/IllegalStateException"))
		msg := e.WriteCStringAlloc("bad token")
		e.natives["a/B.thrower()I"] = jniProgram(t, e, movImm(1, cls), movImm(2, msg), jniCall(jniThrowNew))
		e.natives["a/B.checker()Z"] = jniTailCall(t, e, jniExceptionCheck)

		_, err := e.CallNativeStatic("a/B", "thrower", "()I")
		var x *JavaException
		if !errors.As(err, &x) || x.Class != "java/lang/IllegalStateException" || x.Message != "bad token" {
			t.Fatalf("throwing method returned %v, want the IllegalStateException", err)
		}
		if r, err := e.CallNativeStatic("a/B", "checker", "()Z"); err != nil || r != 0 {
			t.Errorf("next method: ExceptionCheck() = %d, %v; want 0", r, err)
		}

		// Outside CallNative* it stays pending, as JNI says, until cleared.
		if _, err := e.CallFunc(e.natives["a/B.thrower()I"], e.JNIEnv(), 0); err != nil {
			t.Fatal(err)
		}
		if x := e.PendingException(); x == nil || x.Message != "bad token" {
			t.Errorf("PendingException = %v", x)
		}
		// ExceptionOccurred returns the throwable, not a made-up handle.
		h, _ := e.CallFunc(jniTailCall(t, e, jniExceptionOccurred), e.JNIEnv())
		if o := e.NativeObject(h); o == nil || o.Class.Name != "java/lang/IllegalStateException" {
			t.Errorf("ExceptionOccurred = %#x, not the exception", h)
		}
		e.ClearException()
		if x := e.PendingException(); x != nil {
			t.Errorf("still pending after ClearException: %v", x)
		}
	})
}

// A thread's exception is its own.
func TestExceptionIsPerThread(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		cls, msg := uint64(e.classRef("java/lang/Error")), e.WriteCStringAlloc("in thread")
		body := jniProgram(t, e, movImm(1, cls), movImm(2, msg), jniCall(jniThrowNew))
		startThread(t, e, body, e.JNIEnv())
		runThreads(t, e)
		if x := e.PendingException(); x != nil {
			t.Errorf("exception of another thread is pending on the main thread: %v", x)
		}
	})
}

func TestJNIMangle(t *testing.T) {
	for in, want := range map[string]string{
		"com/x/Foo":           "com_x_Foo",
		"com/x/Foo$Inner":     "com_x_Foo_00024Inner",
		"a_b":                 "a_1b",
		"[Ljava/lang/String;": "_3Ljava_lang_String_2",
		"é中":                  "_000e9_04e2d",
	} {
		if got := jniMangle(in); got != want {
			t.Errorf("jniMangle(%q) = %q, want %q", in, got, want)
		}
	}
	// Methods of inner classes used not to be found.
	e := bootWith(t, "interp", func(*Config) {})
	e.syms["Java_a_B_00024C_f"] = mustSym(t, e, "add")
	if !e.HasNativeMethod("a/B$C", "f", "()I") {
		t.Error("Java_a_B_00024C_f not found for a/B$C.f")
	}
}

// Fields preset from Go in Go types. Anything but a uint64 used to read as 0.
func TestHostPresetFields(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		cls := e.vm.ResolveClass("a/B")
		o := &dvm.Object{Class: cls}
		ref := uint64(e.vm.Box(o))
		get := func(typ string, kind uint32, v any) uint64 {
			t.Helper()
			f := cls.FieldID(e.vm, "f"+typ[:1], typ, false)
			e.fields[f.ID] = &fieldRef{cls: cls, f: f}
			o.SetField("a/B->f"+typ[:1]+":"+typ, v)
			fn := jniProgram(t, e, movImm(1, ref), movImm(2, uint64(f.ID)), jniCall(95+kind))
			ret, err := e.callFunc(context.Background(), fn, guestArgs{x: []uint64{e.JNIEnv(), 0}, fpRet: kind == fkFloat || kind == fkDouble})
			if err != nil {
				t.Fatal(err)
			}
			return ret
		}
		if v := get("I", fkInt, int32(-7)); int32(v) != -7 {
			t.Errorf("int field = %d", int32(v))
		}
		if v := get("J", fkLong, 1<<40); v != 1<<40 {
			t.Errorf("long field = %d", v)
		}
		if v := get("Z", fkBoolean, true); v != 1 {
			t.Errorf("boolean field = %d", v)
		}
		if v := get("F", fkFloat, 1.5); math.Float32frombits(uint32(v)) != 1.5 {
			t.Errorf("float field = %#x", v)
		}
		if v := get("D", fkDouble, 2.5); math.Float64frombits(v) != 2.5 {
			t.Errorf("double field = %#x", v)
		}
		if s := e.NativeObject(get("Ljava/lang/String;", fkObject, "hello")); s == nil || s.Value != "hello" || s.Class.Name != "java/lang/String" {
			t.Errorf("string field = %+v", s)
		}
		if v := get("Ljava/lang/Object;", fkObject, nil); v != 0 {
			t.Errorf("null field = %#x", v)
		}
	})
}

// float and double arguments and results, in registers and on the stack.
func TestNativeMethodFloatingPoint(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		// double f(env, cls, jint, jfloat s0, jdouble d1): d1 + s0 + x2
		e.natives["a/B.f(IFD)D"] = writeCode(t, e,
			0x1e22c000, // fcvt d0, s0
			0x1e612800, // fadd d0, d0, d1
			0x1e620041, // scvtf d1, w2
			0x1e612800, // fadd d0, d0, d1
			insnRet)
		r, err := e.CallNativeStatic("a/B", "f", "(IFD)D", ArgInt(3), ArgFloat(1.5), ArgDouble(0.25))
		if got := math.Float64frombits(r); err != nil || got != 4.75 {
			t.Errorf("f(3, 1.5, 0.25) = %v, %v; want 4.75", got, err)
		}
		// float g(nine floats): the ninth is on the stack.
		e.natives["a/B.g(FFFFFFFFF)F"] = writeCode(t, e,
			0xbd4003e1, // ldr s1, [sp]
			0x1e212800, // fadd s0, s0, s1
			insnRet)
		args := make([]JavaArg, 9)
		for i := range args {
			args[i] = ArgFloat(float32(i + 1))
		}
		r, err = e.CallNativeStatic("a/B", "g", "(FFFFFFFFF)F", args...)
		if got := math.Float32frombits(uint32(r)); err != nil || got != 10 {
			t.Errorf("g(1..9) = %v, %v; want 1 + 9", got, err)
		}
	})
}

// References end when JNI says they do, and not earlier. None ever did, so an
// emulator that was not restored to a snapshot kept every string and array.
func TestJNIReferenceLifetimes(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		str := e.WriteCStringAlloc("x")
		newStr := append(movImm(1, str), jniCall(jniNewStringUTF)...)

		// Local references end with the native method, except its result.
		e.natives["a/B.make()Ljava/lang/String;"] = jniProgram(t, e, newStr, newStr, newStr)
		_, _ = e.CallNativeStatic("a/B", "make", "()Ljava/lang/String;")
		before := e.VM().Handles()
		h, err := e.CallNativeStatic("a/B", "make", "()Ljava/lang/String;", ArgString("arg"), ArgBytes(nil))
		if err != nil {
			t.Fatal(err)
		}
		if n := e.VM().Handles() - before; n != 1 {
			t.Errorf("a call left %d handles behind, want only its result", n)
		}
		if o := e.NativeObject(h); o == nil || o.Value != "x" {
			t.Errorf("result = %+v", o)
		}
		e.VM().Release(dvm.Ref(h))
		if n := e.VM().Handles() - before; n != 0 {
			t.Errorf("%d handles left after releasing the result", n)
		}

		// Create + DeleteLocalRef without any frame, as in a CallOffset call.
		loop := jniProgram(t, e, newStr, movReg(1, 0), jniCall(jniDeleteLocalRef))
		for i := 0; i < 200; i++ {
			if _, err := e.CallFunc(loop, e.JNIEnv(), 0); err != nil {
				t.Fatal(err)
			}
		}
		if n := e.VM().Handles() - before; n != 0 {
			t.Errorf("%d of 200 deleted local references are still held", n)
		}
		if n := len(e.mainJNI.refs.order); n > 100 {
			t.Errorf("bookkeeping still lists %d ended references", n)
		}

		// A global reference outlives the local one it was made from.
		e.natives["a/B.global()J"] = jniProgram(t, e, newStr, movReg(20, 0),
			movReg(1, 20), jniCall(jniNewGlobalRef), movReg(9, 0), movReg(1, 20), movReg(20, 9),
			jniCall(jniDeleteLocalRef), movReg(0, 20))
		g, err := e.CallNativeStatic("a/B", "global", "()J")
		if err != nil {
			t.Fatal(err)
		}
		if o := e.NativeObject(g); o == nil || o.Value != "x" {
			t.Errorf("global reference after the call = %+v", o)
		}
		if k := e.refType(dvm.Ref(g)); k != refGlobal {
			t.Errorf("GetObjectRefType = %d, want global", k)
		}
		_, _ = e.CallFunc(jniProgram(t, e, movImm(1, g), jniCall(jniDeleteGlobalRef)), e.JNIEnv(), 0)
		if e.NativeObject(g) != nil {
			t.Error("global reference still valid after DeleteGlobalRef")
		}

		// An array element survives the deletion of the reference it was set from.
		arr := uint64(e.vm.NewObject(e.vm.ResolveClass("[Ljava/lang/String;"), make([]dvm.Ref, 1)))
		set := jniProgram(t, e, newStr, movReg(20, 0),
			movReg(3, 20), movImm(1, arr), movImm(2, 0), jniCall(jniSetObjectArrayElement),
			movReg(1, 20), jniCall(jniDeleteLocalRef),
			movImm(1, arr), movImm(2, 0), jniCall(jniGetObjectArrayElement))
		el, err := e.CallFunc(set, e.JNIEnv(), 0)
		if err != nil {
			t.Fatal(err)
		}
		if o := e.NativeObject(el); o == nil || o.Value != "x" {
			t.Errorf("array element after DeleteLocalRef = %+v", o)
		}

		// Class references come from a cache and handles of the host are its own.
		c := uint64(e.classRef("a/B"))
		own := uint64(dvm.NewString(e.vm, "mine"))
		for _, r := range []uint64{c, own} {
			_, _ = e.CallFunc(jniProgram(t, e, movImm(1, r), jniCall(jniDeleteLocalRef)), e.JNIEnv(), 0)
			if e.NativeObject(r) == nil {
				t.Errorf("DeleteLocalRef ended handle %#x, which the guest does not own", r)
			}
		}
	})
}

// PushLocalFrame / PopLocalFrame end what was created in between, keep the
// result, and cannot close a frame the guest did not open.
func TestLocalFrames(t *testing.T) {
	onEachEngine(t, func(t *testing.T, e *Emulator) {
		str := e.WriteCStringAlloc("x")
		newStr := append(movImm(1, str), jniCall(jniNewStringUTF)...)
		e.natives["a/B.f()Ljava/lang/String;"] = jniProgram(t, e,
			jniCall(jniPushLocalFrame), newStr, newStr, movReg(1, 0), jniCall(jniPopLocalFrame), movReg(20, 0),
			movImm(1, 0), jniCall(jniPopLocalFrame), // unbalanced
			jniCall(jniPushLocalFrame), newStr, // left open
			movReg(0, 20))
		before := e.VM().Handles()
		h, err := e.CallNativeStatic("a/B", "f", "()Ljava/lang/String;")
		if err != nil {
			t.Fatal(err)
		}
		if o := e.NativeObject(h); o == nil || o.Value != "x" {
			t.Errorf("result of PopLocalFrame = %+v", o)
		}
		// (+1: the class reference of a/B is created on first use and cached.)
		if n := e.VM().Handles() - before; n != 2 {
			t.Errorf("%d handles left, want the result and the class", n)
		}
		if n := len(e.mainJNI.refs.frames); n != 0 {
			t.Errorf("%d local frames still open", n)
		}
	})
}
