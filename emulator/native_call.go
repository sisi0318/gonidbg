package emulator

import (
	"fmt"
	"sort"
	"strings"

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
		return uint64(dvm.NewString(e.vm, a.s))
	case argBytes:
		return uint64(dvm.NewByteArray(e.vm, a.b))
	case argObject:
		if a.obj == nil {
			return 0
		}
		return uint64(e.vm.Box(a.obj))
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

// jniMangle encodes a JNI identifier component per the JNI specification
// ('/' -> '_', '_' -> '_1', ';' -> '_2', '[' -> '_3').
func jniMangle(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '/':
			b.WriteByte('_')
		case '_':
			b.WriteString("_1")
		case ';':
			b.WriteString("_2")
		case '[':
			b.WriteString("_3")
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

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
func (e *Emulator) CallNativeStatic(className, name, sig string, args ...JavaArg) (uint64, error) {
	return e.callNative(className, name, sig, uint64(e.classRef(className)), args)
}

// CallNativeInstance invokes an instance JNI native method on receiver thiz.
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
	regs := make([]uint64, 0, len(args)+2)
	regs = append(regs, e.JNIEnv(), receiver)
	for _, a := range args {
		regs = append(regs, e.boxArg(a))
	}
	if e.cfg.Verbose {
		fmt.Printf("[call] %s (fn=0x%x, %d args)\n", key, fn, len(args))
	}
	ret, err := e.CallFunc(fn, regs...)
	if err != nil {
		return 0, fmt.Errorf("call %s: %w", key, err)
	}
	if exited, code := e.GuestExited(); exited {
		return 0, fmt.Errorf("guest exit_group(%d) during %s", code, key)
	}
	return ret, nil
}
