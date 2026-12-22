package emulator

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"unicode/utf16"

	"github.com/sisi0318/gonidbg/dvm"
)

// Reverse JNI bridge: invoking a native method registered with RegisterNatives
// OR exported via standard JNI `Java_<pkg>_<cls>_<method>` symbol mangling,
// from Go — gonidbg's analogue of unidbg's DvmObject.callJniMethod*.

type argKind int

const (
	argInt argKind = iota
	argLong
	argBool
	argRef    // an existing jobject/jclass/jstring handle
	argString // boxed to a fresh jstring
	argBytes  // boxed to a fresh jbyteArray
	argObject // boxed to a fresh jobject
	argFloat  // passed in a floating-point register
	argDouble
)

// JavaArg is one argument to a native method invoked from Go via CallNative*.
type JavaArg struct {
	kind argKind
	u    uint64
	s    string
	b    []byte
	obj  *dvm.Object
}

// ArgInt passes a jint.
func ArgInt(v int32) JavaArg { return JavaArg{kind: argInt, u: uint64(uint32(v))} }

// ArgLong passes a jlong.
func ArgLong(v int64) JavaArg { return JavaArg{kind: argLong, u: uint64(v)} }

// ArgFloat passes a jfloat.
func ArgFloat(v float32) JavaArg { return JavaArg{kind: argFloat, u: uint64(math.Float32bits(v))} }

// ArgDouble passes a jdouble.
func ArgDouble(v float64) JavaArg { return JavaArg{kind: argDouble, u: math.Float64bits(v)} }

// ArgBool passes a jboolean (0/1).
func ArgBool(v bool) JavaArg {
	if v {
		return JavaArg{kind: argBool, u: 1}
	}
	return JavaArg{kind: argBool, u: 0}
}

// ArgString boxes s as a jstring for the call.
func ArgString(s string) JavaArg { return JavaArg{kind: argString, s: s} }

// ArgBytes boxes b as a jbyteArray for the call.
func ArgBytes(b []byte) JavaArg { return JavaArg{kind: argBytes, b: b} }

// ArgObject boxes o (a *dvm.Object) as a fresh jobject handle for the call.
func ArgObject(o *dvm.Object) JavaArg { return JavaArg{kind: argObject, obj: o} }

// ArgRef passes an existing handle directly, preserving object identity.
func ArgRef(r dvm.Ref) JavaArg { return JavaArg{kind: argRef, u: uint64(r)} }

func (e *Emulator) boxArg(a JavaArg) uint64 {
	switch a.kind {
	case argString:
		return e.local(dvm.NewString(e.vm, a.s))
	case argBytes:
		return e.local(dvm.NewByteArray(e.vm, a.b))
	case argObject:
		return e.local(e.vm.Box(a.obj))
	default:
		return a.u
	}
}

// NativeMethod describes a JNI native method registered via RegisterNatives.
type NativeMethod struct {
	Class  string
	Name   string
	Sig    string
	Addr   uint64
	Module string
	Offset uint64
}

// RegisteredNatives returns all JNI methods registered via RegisterNatives,
// sorted by class and method name, with their owning module and offset.
func (e *Emulator) RegisteredNatives() []NativeMethod {
	out := make([]NativeMethod, 0, len(e.natives))
	for key, addr := range e.natives {
		var cls, name, sig string
		if p := strings.IndexByte(key, '('); p >= 0 {
			sig = key[p:]
			head := key[:p]
			if d := strings.LastIndexByte(head, '.'); d >= 0 {
				cls, name = head[:d], head[d+1:]
			} else {
				name = head
			}
		} else {
			name = key
		}
		nm := NativeMethod{Class: cls, Name: name, Sig: sig, Addr: addr}
		if m := e.ModuleAt(addr); m != nil {
			nm.Module = m.Name
			nm.Offset = addr - m.Base
		}
		out = append(out, nm)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Class != out[j].Class {
			return out[i].Class < out[j].Class
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Sig < out[j].Sig
	})
	return out
}

// jniMangle encodes a JNI identifier component per the JNI specification:
// '/' -> "_", '_' -> "_1", ';' -> "_2", '[' -> "_3", and every other character
// that is not an ASCII letter or digit -> "_0" plus four hex digits of its
// UTF-16 code. The '$' of an inner class name is the usual one: "_00024".
func jniMangle(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, c := range utf16.Encode([]rune(s)) {
		switch {
		case c == '/':
			b.WriteByte('_')
		case c == '_':
			b.WriteString("_1")
		case c == ';':
			b.WriteString("_2")
		case c == '[':
			b.WriteString("_3")
		case c >= '0' && c <= '9', c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
			b.WriteByte(byte(c))
		default:
			fmt.Fprintf(&b, "_0%04x", c)
		}
	}
	return b.String()
}

// JavaException is the error CallNativeStatic and CallNativeInstance return when
// the native method left a Java exception pending.
type JavaException struct {
	Class   string      // e.g. "java/lang/IllegalStateException"
	Message string      // "" if it has none, or was not created by ThrowNew
	Object  *dvm.Object // the Throwable
}

func newJavaException(o *dvm.Object) *JavaException {
	x := &JavaException{Class: "java/lang/Throwable", Object: o}
	if o.Class != nil {
		x.Class = o.Class.Name
	}
	switch v := o.Value.(type) {
	case dvm.Exception:
		x.Message = v.Message
	case string:
		x.Message = v
	}
	return x
}

func (x *JavaException) Error() string {
	s := "java exception " + x.Class
	if x.Message != "" {
		s += ": " + x.Message
	}
	return s
}

func (e *Emulator) throwNew(cls *dvm.Class, msg string) {
	e.jni().exc = &dvm.Object{Class: cls, Value: dvm.Exception{Message: msg}}
}

// PendingException returns the Java exception the guest left pending, or nil.
// CallNative* reports it as its error; after calling JNI code some other way
// (CallOffset with JNIEnv, say) check for it here and clear it with
// ClearException, as the VM would on return to Java. It is pending for later
// calls until then.
func (e *Emulator) PendingException() *JavaException {
	if e.jni().exc == nil {
		return nil
	}
	return newJavaException(e.jni().exc)
}

// ClearException discards the pending Java exception, if any.
func (e *Emulator) ClearException() { e.jni().exc = nil }

// resolveNativeAddr looks up a JNI native method first in RegisterNatives, then
// via standard exported JNI symbol mangling (overloaded long form, then short form).
func (e *Emulator) resolveNativeAddr(className, name, sig string) (uint64, bool) {
	key := className + "." + name + sig
	if fn, ok := e.natives[key]; ok {
		return fn, true
	}
	shortSym := "Java_" + jniMangle(className) + "_" + jniMangle(name)
	if strings.HasPrefix(sig, "(") {
		if closeIdx := strings.IndexByte(sig, ')'); closeIdx >= 1 {
			longSym := shortSym + "__" + jniMangle(sig[1:closeIdx])
			if fn, ok := e.Sym(longSym); ok {
				return fn, true
			}
		}
	}
	if fn, ok := e.Sym(shortSym); ok {
		return fn, true
	}
	return 0, false
}

// CallNativeStatic invokes a static JNI native method (registered via
// RegisterNatives or exported as Java_...) with Java-typed args.
//
// The result is what the method returned, by the type in sig: an integer or
// boolean as is, a float or double as its raw bits (math.Float32frombits /
// Float64frombits), an object as a handle for NativeObject. That handle is the
// caller's and stays valid until VM().Release or Restore; the other local
// references of the call end with it, as they do on a device.
//
// If the method throws, the error is (or wraps) a *JavaException.
func (e *Emulator) CallNativeStatic(className, name, sig string, args ...JavaArg) (uint64, error) {
	return e.callNative(className, name, sig, uint64(e.classRef(className)), args)
}

// CallNativeInstance invokes an instance JNI native method on receiver thiz. See
// CallNativeStatic for the result.
func (e *Emulator) CallNativeInstance(thiz dvm.Ref, className, name, sig string, args ...JavaArg) (uint64, error) {
	return e.callNative(className, name, sig, uint64(thiz), args)
}

// NativeObject derefs a native return handle (from CallNative*) to its boxed
// Object — nil for a void/null return.
func (e *Emulator) NativeObject(ret uint64) *dvm.Object { return e.vm.Deref(dvm.Ref(int32(ret))) }

// HasNativeMethod reports whether class.name+sig is available via
// RegisterNatives or an exported Java_* symbol.
func (e *Emulator) HasNativeMethod(className, name, sig string) bool {
	_, ok := e.resolveNativeAddr(className, name, sig)
	return ok
}

func (e *Emulator) callNative(className, name, sig string, receiver uint64, args []JavaArg) (uint64, error) {
	key := className + "." + name + sig
	fn, ok := e.resolveNativeAddr(className, name, sig)
	if !ok {
		return 0, fmt.Errorf("native method %q not found (neither RegisterNatives nor exported Java_* symbol)", key)
	}
	// The method starts without a pending exception and gets a local frame. (If
	// this call comes from a Java upcall, the outer method's are put back.)
	th := e.jni()
	outerExc, frame := th.exc, th.refs.push(false)
	th.exc = nil
	var result dvm.Ref
	defer func() {
		th.exc = outerExc
		e.endFrames(frame, result)
		if e.callDepth == 0 {
			th.refs.drop(result) // the caller's now, not the guest's to delete
		}
	}()

	retType := byte('V')
	if i := strings.IndexByte(sig, ')'); i >= 0 && i+1 < len(sig) {
		retType = sig[i+1]
	}
	call := guestArgs{
		x:     append(make([]uint64, 0, 8), e.JNIEnv(), receiver),
		fpRet: retType == 'F' || retType == 'D',
	}
	for _, a := range args {
		v := e.boxArg(a)
		switch fp := a.kind == argFloat || a.kind == argDouble; {
		case fp && len(call.d) < 8:
			call.d = append(call.d, v)
		case !fp && len(call.x) < 8:
			call.x = append(call.x, v)
		default:
			call.stack = append(call.stack, v)
		}
	}
	if e.cfg.Verbose {
		fmt.Printf("[call] %s (fn=0x%x, %d args)\n", key, fn, len(args))
	}
	ret, err := e.callFunc(e.leaseCtx, fn, call)
	if err != nil {
		return 0, fmt.Errorf("call %s: %w", key, err)
	}
	if exited, code := e.GuestExited(); exited {
		return 0, fmt.Errorf("guest exit_group(%d) during %s", code, key)
	}
	if th.exc != nil {
		return 0, fmt.Errorf("call %s: %w", key, newJavaException(th.exc))
	}
	switch retType {
	case 'F':
		ret = uint64(uint32(ret))
	case 'L', '[':
		result = dvm.Ref(int32(ret))
	}
	return ret, nil
}
