package emulator

import (
	"encoding/binary"
	"fmt"
	"math"
	"reflect"
	"strings"
	"unicode/utf16"

	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/internal/emu"
)

func le64(b []byte) uint64 { return binary.LittleEndian.Uint64(b) }

// utf16le encodes s as little-endian UTF-16 (no terminator) for JNI jchar* APIs.
func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[i*2:], c)
	}
	return out
}

type methodRef struct {
	cls *dvm.Class
	m   *dvm.Method
}

type fieldRef struct {
	cls *dvm.Class
	f   *dvm.Field
}

// decodeVaList extracts n general-purpose (int/long/pointer) varargs from an
// AAPCS64 __va_list:
//
//	struct { void* __stack; void* __gr_top; void* __vr_top; int __gr_offs; int __vr_offs; }
func (e *Emulator) decodeVaList(vaPtr uint64, n int) []uint64 {
	hdr, err := e.be.MemRead(vaPtr, 32)
	if err != nil {
		return make([]uint64, n)
	}
	grTop := le64(hdr[8:])
	stack := le64(hdr[0:])
	grOffs := int64(int32(binary.LittleEndian.Uint32(hdr[24:])))
	out := make([]uint64, n)
	stackPos := stack
	for i := 0; i < n; i++ {
		if grOffs < 0 {
			if v, err := e.be.MemRead(uint64(int64(grTop)+grOffs), 8); err == nil {
				out[i] = le64(v)
			}
			grOffs += 8
		} else {
			if v, err := e.be.MemRead(stackPos, 8); err == nil {
				out[i] = le64(v)
			}
			stackPos += 8
		}
	}
	return out
}

// JNINativeInterface slot indices (0-based within the struct; first 4 reserved).
const (
	jniGetVersion            = 4
	jniDefineClass           = 5
	jniFindClass             = 6
	jniFromReflectedMethod   = 7
	jniFromReflectedField    = 8
	jniToReflectedMethod     = 9
	jniGetSuperclass         = 10
	jniIsAssignableFrom      = 11
	jniToReflectedField      = 12
	jniThrow                 = 13
	jniThrowNew              = 14
	jniExceptionOccurred     = 15
	jniExceptionDescribe     = 16
	jniExceptionClear        = 17
	jniFatalError            = 18
	jniPushLocalFrame        = 19
	jniPopLocalFrame         = 20
	jniNewGlobalRef          = 21
	jniDeleteGlobalRef       = 22
	jniDeleteLocalRef        = 23
	jniIsSameObject          = 24
	jniNewLocalRef           = 25
	jniEnsureLocalCapacity   = 26
	jniAllocObject           = 27
	jniGetObjectClass        = 31
	jniIsInstanceOf          = 32
	jniGetMethodID           = 33
	jniGetFieldID            = 94
	jniGetStaticMethodID     = 113
	jniGetStaticFieldID      = 144
	jniNewString             = 163
	jniGetStringLength       = 164
	jniGetStringChars        = 165
	jniReleaseStringChars    = 166
	jniNewStringUTF          = 167
	jniGetStringUTFLength    = 168
	jniGetStringUTFChars     = 169
	jniReleaseStringUTFChrs  = 170
	jniGetArrayLength        = 171
	jniNewObjectArray        = 172
	jniGetObjectArrayElement = 173
	jniSetObjectArrayElement = 174
	jniRegisterNatives       = 215
	jniUnregisterNatives     = 216
	jniMonitorEnter          = 217
	jniMonitorExit           = 218
	jniGetJavaVM             = 219
	jniGetStringRegion       = 220
	jniGetStringUTFRegion    = 221
	jniExceptionCheck        = 228
	jniNewDirectByteBuffer   = 229
	jniGetDirectBufferAddr   = 230
	jniGetDirectBufferCap    = 231
	jniGetObjectRefType      = 232
)

var jniNames = map[int]string{
	4: "GetVersion", 5: "DefineClass", 6: "FindClass",
	7: "FromReflectedMethod", 8: "FromReflectedField", 9: "ToReflectedMethod",
	10: "GetSuperclass", 11: "IsAssignableFrom", 12: "ToReflectedField",
	13: "Throw", 14: "ThrowNew",
	15: "ExceptionOccurred", 16: "ExceptionDescribe", 17: "ExceptionClear", 18: "FatalError",
	19: "PushLocalFrame", 20: "PopLocalFrame", 21: "NewGlobalRef", 22: "DeleteGlobalRef",
	23: "DeleteLocalRef", 24: "IsSameObject", 25: "NewLocalRef", 26: "EnsureLocalCapacity",
	27: "AllocObject", 28: "NewObject", 29: "NewObjectV", 30: "NewObjectA",
	31: "GetObjectClass", 32: "IsInstanceOf", 33: "GetMethodID",
	34: "CallObjectMethod", 35: "CallObjectMethodV", 36: "CallObjectMethodA",
	37: "CallBooleanMethod", 38: "CallBooleanMethodV", 39: "CallBooleanMethodA",
	40: "CallByteMethod", 41: "CallByteMethodV", 42: "CallByteMethodA",
	43: "CallCharMethod", 44: "CallCharMethodV", 45: "CallCharMethodA",
	46: "CallShortMethod", 47: "CallShortMethodV", 48: "CallShortMethodA",
	49: "CallIntMethod", 50: "CallIntMethodV", 51: "CallIntMethodA",
	52: "CallLongMethod", 53: "CallLongMethodV", 54: "CallLongMethodA",
	55: "CallFloatMethod", 56: "CallFloatMethodV", 57: "CallFloatMethodA",
	58: "CallDoubleMethod", 59: "CallDoubleMethodV", 60: "CallDoubleMethodA",
	61: "CallVoidMethod", 62: "CallVoidMethodV", 63: "CallVoidMethodA",
	94:  "GetFieldID",
	113: "GetStaticMethodID",
	114: "CallStaticObjectMethod", 115: "CallStaticObjectMethodV", 116: "CallStaticObjectMethodA",
	117: "CallStaticBooleanMethod", 118: "CallStaticBooleanMethodV", 119: "CallStaticBooleanMethodA",
	120: "CallStaticByteMethod", 121: "CallStaticByteMethodV", 122: "CallStaticByteMethodA",
	123: "CallStaticCharMethod", 124: "CallStaticCharMethodV", 125: "CallStaticCharMethodA",
	126: "CallStaticShortMethod", 127: "CallStaticShortMethodV", 128: "CallStaticShortMethodA",
	129: "CallStaticIntMethod", 130: "CallStaticIntMethodV", 131: "CallStaticIntMethodA",
	132: "CallStaticLongMethod", 133: "CallStaticLongMethodV", 134: "CallStaticLongMethodA",
	135: "CallStaticFloatMethod", 136: "CallStaticFloatMethodV", 137: "CallStaticFloatMethodA",
	138: "CallStaticDoubleMethod", 139: "CallStaticDoubleMethodV", 140: "CallStaticDoubleMethodA",
	141: "CallStaticVoidMethod", 142: "CallStaticVoidMethodV", 143: "CallStaticVoidMethodA",
	144: "GetStaticFieldID",
	163: "NewString", 164: "GetStringLength", 165: "GetStringChars", 166: "ReleaseStringChars",
	167: "NewStringUTF", 168: "GetStringUTFLength", 169: "GetStringUTFChars",
	170: "ReleaseStringUTFChars", 171: "GetArrayLength",
	172: "NewObjectArray", 173: "GetObjectArrayElement", 174: "SetObjectArrayElement",
	175: "NewBooleanArray", 176: "NewByteArray", 177: "NewCharArray", 178: "NewShortArray",
	179: "NewIntArray", 180: "NewLongArray", 181: "NewFloatArray", 182: "NewDoubleArray",
	183: "GetBooleanArrayElements", 184: "GetByteArrayElements", 185: "GetCharArrayElements", 186: "GetShortArrayElements",
	187: "GetIntArrayElements", 188: "GetLongArrayElements", 189: "GetFloatArrayElements", 190: "GetDoubleArrayElements",
	191: "ReleaseBooleanArrayElements", 192: "ReleaseByteArrayElements", 193: "ReleaseCharArrayElements", 194: "ReleaseShortArrayElements",
	195: "ReleaseIntArrayElements", 196: "ReleaseLongArrayElements", 197: "ReleaseFloatArrayElements", 198: "ReleaseDoubleArrayElements",
	199: "GetBooleanArrayRegion", 200: "GetByteArrayRegion", 201: "GetCharArrayRegion", 202: "GetShortArrayRegion",
	203: "GetIntArrayRegion", 204: "GetLongArrayRegion", 205: "GetFloatArrayRegion", 206: "GetDoubleArrayRegion",
	207: "SetBooleanArrayRegion", 208: "SetByteArrayRegion", 209: "SetCharArrayRegion", 210: "SetShortArrayRegion",
	211: "SetIntArrayRegion", 212: "SetLongArrayRegion", 213: "SetFloatArrayRegion", 214: "SetDoubleArrayRegion",
	215: "RegisterNatives", 216: "UnregisterNatives", 217: "MonitorEnter", 218: "MonitorExit",
	219: "GetJavaVM", 220: "GetStringRegion", 221: "GetStringUTFRegion",
	222: "GetPrimitiveArrayCritical", 223: "ReleasePrimitiveArrayCritical",
	224: "GetStringCritical", 225: "ReleaseStringCritical",
	226: "NewWeakGlobalRef", 227: "DeleteWeakGlobalRef",
	228: "ExceptionCheck",
	229: "NewDirectByteBuffer", 230: "GetDirectBufferAddress", 231: "GetDirectBufferCapacity",
	232: "GetObjectRefType",
}

var jniFieldTypes = [9]string{"Object", "Boolean", "Byte", "Char", "Short", "Int", "Long", "Float", "Double"}

func jniLabel(idx int) string {
	if n := jniNames[idx]; n != "" {
		return n
	}
	switch {
	case idx >= 64 && idx <= 93:
		t := (idx - 64) / 3
		suf := [3]string{"", "V", "A"}[(idx-64)%3]
		types := [10]string{"Object", "Boolean", "Byte", "Char", "Short", "Int", "Long", "Float", "Double", "Void"}
		return "CallNonvirtual" + types[t] + "Method" + suf
	case idx >= 95 && idx <= 103:
		return "Get" + jniFieldTypes[idx-95] + "Field"
	case idx >= 104 && idx <= 112:
		return "Set" + jniFieldTypes[idx-104] + "Field"
	case idx >= 145 && idx <= 153:
		return "GetStatic" + jniFieldTypes[idx-145] + "Field"
	case idx >= 154 && idx <= 162:
		return "SetStatic" + jniFieldTypes[idx-154] + "Field"
	}
	return fmt.Sprintf("JNIEnv[%d]", idx)
}

func (e *Emulator) jarg(b emu.Backend, n int) uint64 {
	v, _ := b.RegRead(emu.RegX0 + emu.Reg(n))
	return v
}

// handleJNI dispatches a JNIEnv function call (by table index) to the dvm layer.
func (e *Emulator) handleJNI(idx int, b emu.Backend) {
	ret := uint64(0)
	fpRet := false // true when result belongs in D0/S0 rather than X0 (AAPCS64)
	detail := ""

	switch {
	case idx == jniGetVersion:
		ret = 0x00010006 // JNI_VERSION_1_6

	case idx == jniDefineClass, idx == jniFindClass:
		name, _ := e.ReadCStr(e.jarg(b, 1)) // both take the name first
		if e.classAllowed(name) {
			ret = uint64(e.classRef(name))
		} else {
			e.throwNew(e.vm.ResolveClass("java/lang/ClassNotFoundException"), name)
		}
		detail = fmt.Sprintf("%q", name)

	case idx == jniFromReflectedMethod:
		if o := e.vm.Deref(dvm.Ref(int32(e.jarg(b, 1)))); o != nil {
			if m, ok := o.Value.(*dvm.Method); ok {
				ret = uint64(m.ID)
			}
		}
	case idx == jniFromReflectedField:
		if o := e.vm.Deref(dvm.Ref(int32(e.jarg(b, 1)))); o != nil {
			if f, ok := o.Value.(*dvm.Field); ok {
				ret = uint64(f.ID)
			}
		}
	case idx == jniToReflectedMethod:
		if mr := e.methods[dvm.Ref(int32(e.jarg(b, 2)))]; mr != nil {
			ret = e.local(e.vm.NewObject(e.vm.ResolveClass("java/lang/reflect/Method"), mr.m))
		}
	case idx == jniToReflectedField:
		if fr := e.fields[dvm.Ref(int32(e.jarg(b, 2)))]; fr != nil {
			ret = e.local(e.vm.NewObject(e.vm.ResolveClass("java/lang/reflect/Field"), fr.f))
		}

	case idx == jniGetObjectClass:
		o := e.vm.Deref(dvm.Ref(int32(e.jarg(b, 1))))
		if o != nil && o.Class != nil {
			ret = uint64(e.classRef(o.Class.Name))
		}

	case idx == jniGetSuperclass:
		if cls := e.derefClass(e.jarg(b, 1)); cls != nil {
			switch {
			case cls.Super != nil:
				ret = uint64(e.classRef(cls.Super.Name))
			case cls.Name != "java/lang/Object":
				ret = uint64(e.classRef("java/lang/Object"))
			}
		}

	case idx == jniIsAssignableFrom:
		if isAssignable(e.derefClass(e.jarg(b, 1)), e.derefClass(e.jarg(b, 2))) {
			ret = 1
		}
	case idx == jniIsInstanceOf:
		o := e.vm.Deref(dvm.Ref(int32(e.jarg(b, 1))))
		if o == nil {
			ret = 1
		} else if isAssignable(o.Class, e.derefClass(e.jarg(b, 2))) {
			ret = 1
		}

	case idx == jniGetMethodID, idx == jniGetStaticMethodID:
		cls := e.derefClass(e.jarg(b, 1))
		name, _ := e.ReadCStr(e.jarg(b, 2))
		sig, _ := e.ReadCStr(e.jarg(b, 3))
		if cls != nil {
			m := cls.MethodID(e.vm, name, sig, idx == jniGetStaticMethodID)
			e.methods[m.ID] = &methodRef{cls: cls, m: m}
			ret = uint64(m.ID)
			detail = fmt.Sprintf("%s.%s%s", cls.Name, name, sig)
		}

	// Instance Call<Type>Method[V/A] (slots 34..63)
	case idx >= 34 && idx <= 63:
		kind := (idx - 34) / 3
		mode := callMode((idx - 34) % 3)
		if obj, sig, va := e.callInstanceInfo(b, mode, false); obj != nil {
			ret, fpRet = e.dispatchInstanceCall(obj, sig, va, kind)
			detail = sig
		}

	// Nonvirtual CallNonvirtual<Type>Method[V/A] (slots 64..93)
	case idx >= 64 && idx <= 93:
		kind := (idx - 64) / 3
		mode := callMode((idx - 64) % 3)
		if obj, sig, va := e.callInstanceInfo(b, mode, true); obj != nil {
			ret, fpRet = e.dispatchInstanceCall(obj, sig, va, kind)
			detail = sig
		}

	// Static CallStatic<Type>Method[V/A] (slots 114..143)
	case idx >= 114 && idx <= 143:
		kind := (idx - 114) / 3
		mode := callMode((idx - 114) % 3)
		if cls, sig, va := e.callStaticInfo(b, mode); cls != nil {
			ret, fpRet = e.dispatchStaticCall(cls, sig, va, kind)
			detail = sig
		}

	case idx == jniEnsureLocalCapacity:
		ret = 0
	case idx == jniPushLocalFrame:
		e.jni().refs.push(true)
	case idx == jniPopLocalFrame:
		ret = e.jarg(b, 1)
		e.popLocalFrame(dvm.Ref(int32(ret)))
	case idx == jniAllocObject:
		if cls := e.derefClass(e.jarg(b, 1)); cls != nil {
			ret = e.local(e.vm.NewObject(cls, nil))
		}
	case idx == jniGetObjectRefType:
		ret = e.refType(dvm.Ref(int32(e.jarg(b, 1))))

	case idx == jniGetFieldID, idx == jniGetStaticFieldID:
		cls := e.derefClass(e.jarg(b, 1))
		name, _ := e.ReadCStr(e.jarg(b, 2))
		sig, _ := e.ReadCStr(e.jarg(b, 3))
		if cls != nil {
			f := cls.FieldID(e.vm, name, sig, idx == jniGetStaticFieldID)
			e.fields[f.ID] = &fieldRef{cls: cls, f: f}
			ret = uint64(f.ID)
			detail = fmt.Sprintf("%s.%s:%s", cls.Name, name, sig)
		}

	// Instance field getters (95..103) and setters (104..112).
	case idx >= 95 && idx <= 103:
		kind := idx - 95
		if obj, sig := e.fieldInfo(b); obj != nil {
			ret, detail = e.getField(obj, sig, kind), sig
			fpRet = kind == fkFloat || kind == fkDouble
		}
	case idx >= 104 && idx <= 112:
		kind := idx - 104
		if obj, sig := e.fieldInfo(b); obj != nil {
			var val uint64
			if kind == fkFloat || kind == fkDouble {
				val, _ = b.RegRead(emu.RegD0) // AAPCS64: first FP param in S0/D0
			} else {
				val = e.jarg(b, 3)
			}
			e.setField(obj, sig, kind, val)
			detail = sig
		}

	// Static field getters (145..153) and setters (154..162).
	case idx >= 145 && idx <= 153:
		kind := idx - 145
		if cls, sig := e.staticFieldInfo(b); sig != "" {
			ret, detail = e.getStaticField(cls, sig, kind), sig
			fpRet = kind == fkFloat || kind == fkDouble
		}
	case idx >= 154 && idx <= 162:
		kind := idx - 154
		if cls, sig := e.staticFieldInfo(b); sig != "" {
			var val uint64
			if kind == fkFloat || kind == fkDouble {
				val, _ = b.RegRead(emu.RegD0)
			} else {
				val = e.jarg(b, 3)
			}
			e.setStaticField(cls, sig, kind, val)
			detail = sig
		}

	case idx == jniRegisterNatives:
		cls := e.derefClass(e.jarg(b, 1))
		methods := e.jarg(b, 2)
		count := e.jarg(b, 3)
		clsName := "?"
		if cls != nil {
			clsName = cls.Name
		}
		if n := int64(int32(count)); n < 0 {
			count = 0
		} else {
			count = uint64(n)
		}
		for i := uint64(0); i < count; i++ {
			ent, err := b.MemRead(methods+i*24, 24)
			if err != nil || len(ent) < 24 {
				if e.cfg.Verbose {
					fmt.Printf("[JNI]   RegisterNatives: entry %d unreadable, stopping\n", i)
				}
				break
			}
			namePtr := le64(ent[0:])
			sigPtr := le64(ent[8:])
			fnPtr := le64(ent[16:])
			name, _ := e.ReadCStr(namePtr)
			sig, _ := e.ReadCStr(sigPtr)
			if cls != nil && !e.vm.Jni().AcceptMethod(e.vm, cls, clsName+"->"+name+sig, false) {
				if e.cfg.Verbose {
					fmt.Printf("[JNI]   reject %s->%s%s\n", clsName, name, sig)
				}
				continue
			}
			key := clsName + "." + name + sig
			e.natives[key] = fnPtr
			if e.cfg.Verbose {
				fmt.Printf("[JNI]   register %s -> 0x%x (%s)\n", key, fnPtr, e.NearestSym(fnPtr))
			}
		}
		detail = fmt.Sprintf("%s count=%d", clsName, count)
		ret = 0

	case idx == jniUnregisterNatives:
		if cls := e.derefClass(e.jarg(b, 1)); cls != nil {
			prefix := cls.Name + "."
			for k := range e.natives {
				if len(k) > len(prefix) && k[:len(prefix)] == prefix {
					delete(e.natives, k)
				}
			}
		}
		ret = 0

	case idx == jniNewString:
		n := jsize(e.jarg(b, 2))
		s := ""
		if raw, err := e.be.MemRead(e.jarg(b, 1), uint64(n)*2); err == nil {
			u := make([]uint16, n)
			for i := range u {
				u[i] = binary.LittleEndian.Uint16(raw[i*2:])
			}
			s = string(utf16.Decode(u))
		}
		ret = e.local(dvm.NewString(e.vm, s))

	case idx == jniNewStringUTF:
		if p := e.jarg(b, 1); p != 0 { // NewStringUTF(NULL) is NULL
			s, _ := e.ReadCStr(p)
			ret = e.local(dvm.NewString(e.vm, s))
		}

	case idx == jniGetStringLength:
		ret = uint64(len(utf16.Encode([]rune(e.gstr(e.jarg(b, 1))))))
	case idx == jniGetStringUTFLength:
		ret = uint64(len(e.gstr(e.jarg(b, 1))))
	case idx == jniGetStringUTFChars:
		s := e.gstr(e.jarg(b, 1))
		ret = e.WriteScratch(append([]byte(s), 0))
		e.jniScratch[ret] = true
		if cp := e.jarg(b, 2); cp != 0 {
			_ = e.be.MemWrite(cp, []byte{1})
		}
	case idx == jniReleaseStringUTFChrs, idx == jniReleaseStringChars, idx == 225: // 225 = ReleaseStringCritical
		if cptr := e.jarg(b, 2); cptr != 0 && e.jniScratch[cptr] {
			delete(e.jniScratch, cptr)
			e.Free(cptr)
		}
		ret = 0
	case idx == jniGetStringChars:
		ret = e.WriteScratch(append(utf16le(e.gstr(e.jarg(b, 1))), 0, 0))
		e.jniScratch[ret] = true
		if cp := e.jarg(b, 2); cp != 0 {
			_ = e.be.MemWrite(cp, []byte{1})
		}
	case idx == 224: // GetStringCritical
		ret = e.WriteScratch(append(utf16le(e.gstr(e.jarg(b, 1))), 0, 0))
		e.jniScratch[ret] = true
		if cp := e.jarg(b, 2); cp != 0 {
			_ = e.be.MemWrite(cp, []byte{0})
		}
	case idx == jniGetStringRegion:
		u := utf16.Encode([]rune(e.gstr(e.jarg(b, 1))))
		if s, end, ok := jregion(e.jarg(b, 2), e.jarg(b, 3), len(u)); ok {
			out := make([]byte, (end-s)*2)
			for i, c := range u[s:end] {
				binary.LittleEndian.PutUint16(out[i*2:], c)
			}
			_ = e.be.MemWrite(e.jarg(b, 4), out)
		}
	case idx == jniGetStringUTFRegion:
		u := utf16.Encode([]rune(e.gstr(e.jarg(b, 1))))
		if s, end, ok := jregion(e.jarg(b, 2), e.jarg(b, 3), len(u)); ok {
			_ = e.be.MemWrite(e.jarg(b, 4), append([]byte(string(utf16.Decode(u[s:end]))), 0))
		}

	case idx == jniGetArrayLength:
		ret = uint64(arrayLength(e.vm.Deref(dvm.Ref(int32(e.jarg(b, 1))))))

	case idx == jniNewObjectArray:
		n := jsize(e.jarg(b, 1))
		initRef := dvm.Ref(int32(e.jarg(b, 3)))
		e.keepRef(initRef)
		arr := make([]dvm.Ref, n)
		for i := range arr {
			arr[i] = initRef
		}
		ret = e.local(e.vm.NewObject(e.vm.ResolveClass("[Ljava/lang/Object;"), arr))
	case idx == jniGetObjectArrayElement:
		if o := e.vm.Deref(dvm.Ref(int32(e.jarg(b, 1)))); o != nil {
			i := int(int32(e.jarg(b, 2)))
			switch a := o.Value.(type) {
			case []dvm.Ref:
				if i >= 0 && i < len(a) {
					ret = uint64(a[i])
				}
			case []*dvm.Object:
				if i >= 0 && i < len(a) && a[i] != nil {
					ret = e.local(e.vm.Box(a[i]))
				}
			}
		}
	case idx == jniSetObjectArrayElement:
		if o := e.vm.Deref(dvm.Ref(int32(e.jarg(b, 1)))); o != nil {
			i := int(int32(e.jarg(b, 2)))
			valRef := dvm.Ref(int32(e.jarg(b, 3)))
			switch a := o.Value.(type) {
			case []dvm.Ref:
				if i >= 0 && i < len(a) {
					a[i] = valRef
					e.keepRef(valRef)
				}
			case []*dvm.Object:
				if i >= 0 && i < len(a) {
					a[i] = e.vm.Deref(valRef)
				}
			}
		}

	// All 8 primitive array types: Boolean(0), Byte(1), Char(2), Short(3), Int(4), Long(5), Float(6), Double(7)
	case idx >= 175 && idx <= 182: // New<Primitive>Array
		ret = e.local(e.newPrimArray(idx-175, jsize(e.jarg(b, 1))))
	case idx >= 183 && idx <= 190: // Get<Primitive>ArrayElements
		ret = e.pinPrimArray(e.jarg(b, 1), e.jarg(b, 2), true)
	case idx >= 191 && idx <= 198: // Release<Primitive>ArrayElements
		e.unpinPrimArray(e.jarg(b, 1), e.jarg(b, 2), e.jarg(b, 3))
	case idx >= 199 && idx <= 206: // Get<Primitive>ArrayRegion
		e.getPrimArrayRegion(e.jarg(b, 1), e.jarg(b, 2), e.jarg(b, 3), e.jarg(b, 4))
	case idx >= 207 && idx <= 214: // Set<Primitive>ArrayRegion
		e.setPrimArrayRegion(e.jarg(b, 1), e.jarg(b, 2), e.jarg(b, 3), e.jarg(b, 4))
	case idx == 222: // GetPrimitiveArrayCritical
		ret = e.pinPrimArray(e.jarg(b, 1), e.jarg(b, 2), false)
	case idx == 223: // ReleasePrimitiveArrayCritical
		e.unpinPrimArray(e.jarg(b, 1), e.jarg(b, 2), e.jarg(b, 3))

	case idx == jniNewLocalRef:
		ret = e.local(e.vm.Box(e.vm.Deref(dvm.Ref(int32(e.jarg(b, 1))))))
	case idx == jniNewGlobalRef:
		ret = e.newGlobal(dvm.Ref(int32(e.jarg(b, 1))), refGlobal)
	case idx == 226: // NewWeakGlobalRef
		ret = e.newGlobal(dvm.Ref(int32(e.jarg(b, 1))), refWeakGlobal)
	case idx == jniDeleteLocalRef:
		e.deleteLocal(dvm.Ref(int32(e.jarg(b, 1))))
	// 227 = DeleteWeakGlobalRef. It was listed with the string-release calls
	// above, which read their buffer pointer from X2 — a register this call
	// does not set — and would have freed a live string buffer if the stale
	// value there happened to be one.
	case idx == jniDeleteGlobalRef, idx == 227:
		e.deleteGlobal(dvm.Ref(int32(e.jarg(b, 1))))

	case idx == jniThrow:
		if o := e.vm.Deref(dvm.Ref(int32(e.jarg(b, 1)))); o != nil {
			e.jni().exc = o
			detail = newJavaException(o).Error()
		}
	case idx == jniThrowNew:
		cls := e.derefClass(e.jarg(b, 1))
		if cls == nil {
			cls = e.vm.ResolveClass("java/lang/Throwable")
		}
		msg, _ := e.ReadCStr(e.jarg(b, 2))
		e.throwNew(cls, msg)
		detail = newJavaException(e.jni().exc).Error()
	case idx == jniExceptionCheck:
		if e.jni().exc != nil {
			ret = 1
		}
	case idx == jniExceptionOccurred:
		ret = e.local(e.vm.Box(e.jni().exc))
	case idx == jniExceptionClear, idx == jniExceptionDescribe:
		if e.jni().exc != nil {
			detail = newJavaException(e.jni().exc).Error()
		}
		e.jni().exc = nil
	case idx == jniFatalError:
		msg, _ := e.ReadCStr(e.jarg(b, 1))
		detail = fmt.Sprintf("FATAL: %q", msg)
		e.kctx.Exited = true
		e.kctx.ExitCode = 1
		_ = b.Stop()

	case idx == 28, idx == 29, idx == 30: // NewObject[V/A]
		if cls := e.derefClass(e.jarg(b, 1)); cls != nil {
			sig := cls.Name + "-><init>"
			var args []uint64
			if mr := e.methods[dvm.Ref(int32(e.jarg(b, 2)))]; mr != nil {
				sig = cls.Name + "->" + mr.m.Name + mr.m.Sig
				args = e.callArgs(b, modeOf(idx, 28), 3, mr.m.Sig)
			}
			if o := e.vm.Jni().NewObjectV(e.vm, cls, sig, dvm.NewVaList(e.vm, args)); o != nil {
				ret = e.local(e.vm.Box(o))
			} else {
				ret = e.local(e.vm.NewObject(cls, nil))
			}
			detail = sig
		}

	case idx == jniMonitorEnter, idx == jniMonitorExit:
		ret = 0

	case idx == jniGetJavaVM:
		_ = putU64(b, e.jarg(b, 1), e.javaVM)
		ret = 0

	case idx == jniIsSameObject:
		a, c := e.jarg(b, 1), e.jarg(b, 2)
		oa, oc := e.vm.Deref(dvm.Ref(int32(a))), e.vm.Deref(dvm.Ref(int32(c)))
		if a == c || (oa != nil && oa == oc) {
			ret = 1
		}

	// NIO Direct ByteBuffers
	case idx == jniNewDirectByteBuffer:
		addr, capVal := e.jarg(b, 1), int64(e.jarg(b, 2))
		ret = e.local(dvm.NewDirectByteBuffer(e.vm, addr, capVal))
		detail = fmt.Sprintf("addr=0x%x cap=%d", addr, capVal)
	case idx == jniGetDirectBufferAddr:
		if o := e.vm.Deref(dvm.Ref(int32(e.jarg(b, 1)))); o != nil {
			if db, ok := o.Value.(dvm.DirectBuffer); ok {
				ret = db.Addr
			}
		}
	case idx == jniGetDirectBufferCap:
		if o := e.vm.Deref(dvm.Ref(int32(e.jarg(b, 1)))); o != nil {
			if db, ok := o.Value.(dvm.DirectBuffer); ok {
				ret = uint64(db.Capacity)
			} else {
				ret = ^uint64(0) // -1 per JNI spec for non-direct buffer
			}
		} else {
			ret = ^uint64(0)
		}

	default:
		detail = "(unhandled)"
		ret = 0
	}

	if e.cfg.Verbose {
		if detail != "" {
			fmt.Printf("[JNI] %-28s %s -> 0x%x\n", jniLabel(idx), detail, ret)
		} else {
			fmt.Printf("[JNI] %-28s -> 0x%x\n", jniLabel(idx), ret)
		}
	}
	if e.cfg.JNITrace != nil {
		e.writeJNITrace(idx, detail, ret, fpRet)
	}
	if fpRet {
		_ = b.RegWrite(emu.RegD0, ret)
	} else {
		_ = b.RegWrite(emu.RegX0, ret)
	}
}

func (e *Emulator) writeJNITrace(idx int, detail string, ret uint64, fpRet bool) {
	retFmt := fmt.Sprintf("0x%x", ret)
	if fpRet {
		switch idx {
		case 55, 56, 57, 81, 82, 83, 102, 135, 136, 137, 152: // float returns
			retFmt = fmt.Sprintf("%g (S0)", math.Float32frombits(uint32(ret)))
		default:
			retFmt = fmt.Sprintf("%g (D0)", math.Float64frombits(ret))
		}
	} else if ret != 0 && jniReturnsRef(idx) {
		if o := e.vm.Deref(dvm.Ref(int32(ret))); o != nil {
			switch v := o.Value.(type) {
			case string:
				preview := v
				if len(preview) > 64 {
					preview = preview[:64] + "..."
				}
				retFmt = fmt.Sprintf("ref=0x%x %q", ret, preview)
			case []byte:
				retFmt = fmt.Sprintf("ref=0x%x byte[%d]", ret, len(v))
			default:
				if o.Class != nil {
					retFmt = fmt.Sprintf("ref=0x%x <%s>", ret, o.Class.Name)
				}
			}
		}
	}
	if detail != "" {
		fmt.Fprintf(e.cfg.JNITrace, "[jni] %-28s %s -> %s\n", jniLabel(idx), detail, retFmt)
	} else {
		fmt.Fprintf(e.cfg.JNITrace, "[jni] %-28s -> %s\n", jniLabel(idx), retFmt)
	}
}

func jniReturnsRef(idx int) bool {
	switch {
	case idx == jniFindClass, idx == jniGetSuperclass, idx == jniAllocObject,
		idx == 28, idx == 29, idx == 30, idx == jniGetObjectClass,
		idx == 34, idx == 35, idx == 36, idx == 64, idx == 65, idx == 66,
		idx == 95, idx == 114, idx == 115, idx == 116, idx == 145,
		idx == jniNewString, idx == jniNewStringUTF, idx == jniNewObjectArray,
		idx == jniGetObjectArrayElement, idx >= 175 && idx <= 182,
		idx == jniNewDirectByteBuffer:
		return true
	}
	return false
}

// JNI Call<Type>Method type indices (0..9).
const (
	ckObject = iota
	ckBoolean
	ckByte
	ckChar
	ckShort
	ckInt
	ckLong
	ckFloat
	ckDouble
	ckVoid
)

func (e *Emulator) dispatchInstanceCall(obj *dvm.Object, sig string, va *dvm.VaList, kind int) (ret uint64, fp bool) {
	j := e.vm.Jni()
	switch kind {
	case ckObject:
		if o := j.CallObjectMethodV(e.vm, obj, sig, va); o != nil {
			return e.local(e.vm.Box(o)), false
		}
	case ckBoolean:
		if j.CallBooleanMethodV(e.vm, obj, sig, va) {
			return 1, false
		}
	case ckByte:
		return uint64(uint32(int32(j.CallByteMethodV(e.vm, obj, sig, va)))), false
	case ckChar:
		return uint64(j.CallCharMethodV(e.vm, obj, sig, va)), false
	case ckShort:
		return uint64(uint32(int32(j.CallShortMethodV(e.vm, obj, sig, va)))), false
	case ckInt:
		return uint64(uint32(j.CallIntMethodV(e.vm, obj, sig, va))), false
	case ckLong:
		return uint64(j.CallLongMethodV(e.vm, obj, sig, va)), false
	case ckFloat:
		return uint64(math.Float32bits(j.CallFloatMethodV(e.vm, obj, sig, va))), true
	case ckDouble:
		return math.Float64bits(j.CallDoubleMethodV(e.vm, obj, sig, va)), true
	case ckVoid:
		j.CallVoidMethodV(e.vm, obj, sig, va)
	}
	return 0, false
}

func (e *Emulator) dispatchStaticCall(cls *dvm.Class, sig string, va *dvm.VaList, kind int) (ret uint64, fp bool) {
	j := e.vm.Jni()
	switch kind {
	case ckObject:
		if o := j.CallStaticObjectMethodV(e.vm, cls, sig, va); o != nil {
			return e.local(e.vm.Box(o)), false
		}
	case ckBoolean:
		if j.CallStaticBooleanMethodV(e.vm, cls, sig, va) {
			return 1, false
		}
	case ckByte:
		return uint64(uint32(int32(j.CallStaticByteMethodV(e.vm, cls, sig, va)))), false
	case ckChar:
		return uint64(j.CallStaticCharMethodV(e.vm, cls, sig, va)), false
	case ckShort:
		return uint64(uint32(int32(j.CallStaticShortMethodV(e.vm, cls, sig, va)))), false
	case ckInt:
		return uint64(uint32(j.CallStaticIntMethodV(e.vm, cls, sig, va))), false
	case ckLong:
		return uint64(j.CallStaticLongMethodV(e.vm, cls, sig, va)), false
	case ckFloat:
		return uint64(math.Float32bits(j.CallStaticFloatMethodV(e.vm, cls, sig, va))), true
	case ckDouble:
		return math.Float64bits(j.CallStaticDoubleMethodV(e.vm, cls, sig, va)), true
	case ckVoid:
		j.CallStaticVoidMethodV(e.vm, cls, sig, va)
	}
	return 0, false
}

// ---- primitive array helpers (all 8 JNI primitive types) -------------------

func arrayLength(o *dvm.Object) int {
	if o == nil {
		return 0
	}
	switch v := o.Value.(type) {
	case []byte:
		return len(v)
	case []bool:
		return len(v)
	case []uint16:
		return len(v)
	case []int16:
		return len(v)
	case []int32:
		return len(v)
	case []int64:
		return len(v)
	case []float32:
		return len(v)
	case []float64:
		return len(v)
	case []*dvm.Object:
		return len(v)
	case []dvm.Ref:
		return len(v)
	}
	return 0
}

func (e *Emulator) newPrimArray(kind int, n int) dvm.Ref {
	switch kind {
	case 0: // Boolean
		return dvm.NewBooleanArray(e.vm, make([]bool, n))
	case 1: // Byte
		return dvm.NewByteArray(e.vm, make([]byte, n))
	case 2: // Char
		return dvm.NewCharArray(e.vm, make([]uint16, n))
	case 3: // Short
		return dvm.NewShortArray(e.vm, make([]int16, n))
	case 4: // Int
		return dvm.NewIntArray(e.vm, make([]int32, n))
	case 5: // Long
		return dvm.NewLongArray(e.vm, make([]int64, n))
	case 6: // Float
		return dvm.NewFloatArray(e.vm, make([]float32, n))
	case 7: // Double
		return dvm.NewDoubleArray(e.vm, make([]float64, n))
	}
	return 0
}

func encodePrimSlice(o *dvm.Object) (raw []byte, elemSize int) {
	if o == nil {
		return nil, 1
	}
	switch v := o.Value.(type) {
	case []byte:
		return v, 1
	case []bool:
		out := make([]byte, len(v))
		for i, b := range v {
			if b {
				out[i] = 1
			}
		}
		return out, 1
	case []uint16:
		out := make([]byte, len(v)*2)
		for i, x := range v {
			binary.LittleEndian.PutUint16(out[i*2:], x)
		}
		return out, 2
	case []int16:
		out := make([]byte, len(v)*2)
		for i, x := range v {
			binary.LittleEndian.PutUint16(out[i*2:], uint16(x))
		}
		return out, 2
	case []int32:
		out := make([]byte, len(v)*4)
		for i, x := range v {
			binary.LittleEndian.PutUint32(out[i*4:], uint32(x))
		}
		return out, 4
	case []int64:
		out := make([]byte, len(v)*8)
		for i, x := range v {
			binary.LittleEndian.PutUint64(out[i*8:], uint64(x))
		}
		return out, 8
	case []float32:
		out := make([]byte, len(v)*4)
		for i, x := range v {
			binary.LittleEndian.PutUint32(out[i*4:], math.Float32bits(x))
		}
		return out, 4
	case []float64:
		out := make([]byte, len(v)*8)
		for i, x := range v {
			binary.LittleEndian.PutUint64(out[i*8:], math.Float64bits(x))
		}
		return out, 8
	}
	return nil, 1
}

func decodePrimSlice(o *dvm.Object, startElem, count int, src []byte) {
	if o == nil {
		return
	}
	switch v := o.Value.(type) {
	case []byte:
		copy(v[startElem:startElem+count], src)
	case []bool:
		for i := 0; i < count; i++ {
			v[startElem+i] = src[i] != 0
		}
	case []uint16:
		for i := 0; i < count; i++ {
			v[startElem+i] = binary.LittleEndian.Uint16(src[i*2:])
		}
	case []int16:
		for i := 0; i < count; i++ {
			v[startElem+i] = int16(binary.LittleEndian.Uint16(src[i*2:]))
		}
	case []int32:
		for i := 0; i < count; i++ {
			v[startElem+i] = int32(binary.LittleEndian.Uint32(src[i*4:]))
		}
	case []int64:
		for i := 0; i < count; i++ {
			v[startElem+i] = int64(binary.LittleEndian.Uint64(src[i*8:]))
		}
	case []float32:
		for i := 0; i < count; i++ {
			v[startElem+i] = math.Float32frombits(binary.LittleEndian.Uint32(src[i*4:]))
		}
	case []float64:
		for i := 0; i < count; i++ {
			v[startElem+i] = math.Float64frombits(binary.LittleEndian.Uint64(src[i*8:]))
		}
	}
}

func (e *Emulator) pinPrimArray(arrRef, isCopyPtr uint64, reportCopy bool) uint64 {
	o := e.vm.Deref(dvm.Ref(int32(arrRef)))
	raw, _ := encodePrimSlice(o)
	p := e.WriteScratch(raw)
	e.arrayPins[p] = dvm.Ref(int32(arrRef))
	if isCopyPtr != 0 {
		var flag byte
		if reportCopy {
			flag = 1
		}
		_ = e.be.MemWrite(isCopyPtr, []byte{flag})
	}
	return p
}

func (e *Emulator) unpinPrimArray(arrRef, ptr, mode uint64) {
	if mode != 2 { // 2 = JNI_ABORT
		if o := e.vm.Deref(dvm.Ref(int32(arrRef))); o != nil {
			n := arrayLength(o)
			if raw, _ := encodePrimSlice(o); len(raw) > 0 {
				if d, err := e.be.MemRead(ptr, uint64(len(raw))); err == nil {
					decodePrimSlice(o, 0, n, d)
				}
			}
		}
	}
	if mode != 1 { // 1 = JNI_COMMIT (copy back, keep pinned)
		if _, wasPinned := e.arrayPins[ptr]; wasPinned {
			delete(e.arrayPins, ptr)
			e.Free(ptr)
		}
	}
}

func (e *Emulator) getPrimArrayRegion(arrRef, rawStart, rawLen, dst uint64) {
	o := e.vm.Deref(dvm.Ref(int32(arrRef)))
	if o == nil {
		return
	}
	n := arrayLength(o)
	s, end, ok := jregion(rawStart, rawLen, n)
	if !ok {
		return
	}
	raw, esz := encodePrimSlice(o)
	_ = e.be.MemWrite(dst, raw[s*esz:end*esz])
}

func (e *Emulator) setPrimArrayRegion(arrRef, rawStart, rawLen, src uint64) {
	o := e.vm.Deref(dvm.Ref(int32(arrRef)))
	if o == nil {
		return
	}
	n := arrayLength(o)
	s, end, ok := jregion(rawStart, rawLen, n)
	if !ok {
		return
	}
	_, esz := encodePrimSlice(o)
	byteCount := uint64((end - s) * esz)
	if d, err := e.be.MemRead(src, byteCount); err == nil {
		decodePrimSlice(o, s, end-s, d)
	}
}

// ---- call argument decoding ------------------------------------------------

type callMode int

const (
	modeDirect callMode = iota
	modeV
	modeA
)

func modeOf(idx, base int) callMode { return callMode(idx - base) }

// jniParamKinds splits a JNI method descriptor such as "(ILjava/lang/String;[BD)V"
// into one type character per parameter: the primitive's own letter, 'L' for an
// object and '[' for an array. ok is false for a descriptor it cannot parse.
func jniParamKinds(sig string) (kinds []byte, ok bool) {
	if len(sig) < 2 || sig[0] != '(' {
		return nil, false
	}
	for i := 1; i < len(sig); i++ {
		switch c := sig[i]; c {
		case ')':
			return kinds, true
		case 'Z', 'B', 'C', 'S', 'I', 'J', 'F', 'D':
			kinds = append(kinds, c)
		case 'L':
			end := strings.IndexByte(sig[i:], ';')
			if end < 0 {
				return nil, false
			}
			kinds = append(kinds, 'L')
			i += end
		case '[':
			for i < len(sig) && sig[i] == '[' {
				i++
			}
			if i >= len(sig) {
				return nil, false
			}
			if sig[i] == 'L' {
				end := strings.IndexByte(sig[i:], ';')
				if end < 0 {
					return nil, false
				}
				i += end
			}
			kinds = append(kinds, '[')
		default:
			return nil, false
		}
	}
	return nil, false
}

// promotedFP converts a variadic floating-point argument to the form VaList
// expects. C promotes a float passed through "..." to double, so both 'F' and
// 'D' arrive as a double; GetFloatArg reads float32 bits, GetDoubleArg float64.
func promotedFP(kind byte, raw uint64) uint64 {
	if kind == 'F' {
		return uint64(math.Float32bits(float32(math.Float64frombits(raw))))
	}
	return raw
}

func (e *Emulator) readU64(addr uint64) uint64 {
	v, err := e.be.MemRead(addr, 8)
	if err != nil || len(v) < 8 {
		return 0
	}
	return le64(v)
}

// callArgs decodes the Java arguments of a Call*Method / NewObject upcall into
// one 64-bit slot per parameter, in declaration order.
//
// sig is the method descriptor. It decides where each argument lives: AAPCS64
// passes float/double in V0..V7 (and va_list keeps them in a separate save
// area), so reading only the general-purpose registers — which is all this used
// to do — returned garbage for every floating-point parameter and shifted every
// integer parameter after it. Without a usable descriptor the old layout
// (16 general-purpose slots) is kept.
func (e *Emulator) callArgs(b emu.Backend, mode callMode, argPtr int, sig string) []uint64 {
	kinds, ok := jniParamKinds(sig)
	if !ok {
		return e.callArgsUntyped(b, mode, argPtr)
	}
	out := make([]uint64, len(kinds))
	switch mode {
	case modeA:
		// jvalue[]: one 8-byte union per parameter; a jfloat is stored as float32.
		p := e.jarg(b, argPtr)
		if p == 0 {
			return out
		}
		for i := range kinds {
			out[i] = e.readU64(p + uint64(i)*8)
		}
	case modeV:
		// AAPCS64 va_list { __stack, __gr_top, __vr_top, __gr_offs, __vr_offs }.
		hdr, err := e.be.MemRead(e.jarg(b, argPtr), 32)
		if err != nil || len(hdr) < 32 {
			return out
		}
		stack, grTop, vrTop := le64(hdr[0:]), le64(hdr[8:]), le64(hdr[16:])
		grOffs := int64(int32(binary.LittleEndian.Uint32(hdr[24:])))
		vrOffs := int64(int32(binary.LittleEndian.Uint32(hdr[28:])))
		for i, k := range kinds {
			switch {
			case (k == 'F' || k == 'D') && vrOffs < 0:
				out[i] = promotedFP(k, e.readU64(uint64(int64(vrTop)+vrOffs)))
				vrOffs += 16
			case k == 'F' || k == 'D':
				out[i] = promotedFP(k, e.readU64(stack))
				stack += 8
			case grOffs < 0:
				out[i] = e.readU64(uint64(int64(grTop) + grOffs))
				grOffs += 8
			default:
				out[i] = e.readU64(stack)
				stack += 8
			}
		}
	default:
		// Variadic call: named arguments occupy X0..X(argPtr-1); the rest go to
		// X(argPtr)..X7 or D0..D7 by class, then to the stack in order.
		sp, _ := b.RegRead(emu.RegSP)
		gp, fp := argPtr, 0
		for i, k := range kinds {
			switch {
			case (k == 'F' || k == 'D') && fp < 8:
				v, _ := b.RegRead(emu.RegD0 + emu.Reg(fp))
				out[i] = promotedFP(k, v)
				fp++
			case k == 'F' || k == 'D':
				out[i] = promotedFP(k, e.readU64(sp))
				sp += 8
			case gp <= 7:
				out[i] = e.jarg(b, gp)
				gp++
			default:
				out[i] = e.readU64(sp)
				sp += 8
			}
		}
	}
	return out
}

// callArgsUntyped is the descriptor-less fallback: 16 general-purpose slots.
func (e *Emulator) callArgsUntyped(b emu.Backend, mode callMode, argPtr int) []uint64 {
	const wantArgs = 16
	switch mode {
	case modeV:
		return e.decodeVaList(e.jarg(b, argPtr), wantArgs)
	case modeA:
		return e.decodeJValues(e.jarg(b, argPtr), wantArgs)
	default:
		out := make([]uint64, 0, wantArgs)
		for i := argPtr; i <= 7; i++ {
			out = append(out, e.jarg(b, i))
		}
		// Read AAPCS64 stack spill slots for direct calls with > (8-argPtr) args.
		if sp, err := b.RegRead(emu.RegSP); err == nil && sp != 0 {
			for k := 0; len(out) < wantArgs; k++ {
				v, err := e.be.MemRead(sp+uint64(k)*8, 8)
				if err != nil {
					break
				}
				out = append(out, le64(v))
			}
		}
		return out
	}
}

func (e *Emulator) decodeJValues(p uint64, n int) []uint64 {
	out := make([]uint64, n)
	if p == 0 {
		return out
	}
	for i := 0; i < n; i++ {
		v, err := e.be.MemRead(p+uint64(i)*8, 8)
		if err != nil {
			break
		}
		out[i] = le64(v)
	}
	return out
}

func (e *Emulator) callStaticInfo(b emu.Backend, mode callMode) (*dvm.Class, string, *dvm.VaList) {
	mr := e.methods[dvm.Ref(int32(e.jarg(b, 2)))]
	if mr == nil {
		return nil, "", nil
	}
	args := e.callArgs(b, mode, 3, mr.m.Sig)
	return mr.cls, mr.cls.Name + "->" + mr.m.Name + mr.m.Sig, dvm.NewVaList(e.vm, args)
}

func (e *Emulator) callInstanceInfo(b emu.Backend, mode callMode, nonvirt bool) (*dvm.Object, string, *dvm.VaList) {
	obj := e.vm.Deref(dvm.Ref(int32(e.jarg(b, 1))))
	midArg := 2
	argStart := 3
	var targetCls *dvm.Class
	if nonvirt {
		targetCls = e.derefClass(e.jarg(b, 2))
		midArg = 3
		argStart = 4
	}
	mr := e.methods[dvm.Ref(int32(e.jarg(b, midArg)))]
	if obj == nil || mr == nil {
		return nil, "", nil
	}
	if targetCls == nil {
		targetCls = mr.cls
	}
	args := e.callArgs(b, mode, argStart, mr.m.Sig)
	return obj, targetCls.Name + "->" + mr.m.Name + mr.m.Sig, dvm.NewVaList(e.vm, args)
}

const maxJArray = 1 << 26 // 64 Mi elements

func jsize(raw uint64) int {
	n := int(int32(raw))
	if n < 0 {
		return 0
	}
	if n > maxJArray {
		return maxJArray
	}
	return n
}

func jregion(rawStart, rawLen uint64, n int) (start, end int, ok bool) {
	s, l := int64(int32(rawStart)), int64(int32(rawLen))
	if s < 0 || l < 0 || s+l > int64(n) {
		return 0, 0, false
	}
	return int(s), int(s + l), true
}

// isAssignable walks both Super and implemented Interfaces loaded via LoadDex.
func isAssignable(sub, target *dvm.Class) bool {
	if sub == nil || target == nil {
		return true
	}
	if target.Name == "java/lang/Object" || sub.Name == target.Name {
		return true
	}
	seen := map[string]bool{}
	queue := []*dvm.Class{sub}
	for len(queue) > 0 && len(seen) < 256 {
		c := queue[0]
		queue = queue[1:]
		if c == nil || seen[c.Name] {
			continue
		}
		seen[c.Name] = true
		if c.Name == target.Name {
			return true
		}
		if c.Super != nil {
			queue = append(queue, c.Super)
		}
		queue = append(queue, c.Interfaces...)
	}
	// If sub has neither a recorded superclass nor interfaces (no DEX loaded),
	// preserve the permissive fallback unless both are distinct well-known built-ins.
	if sub.Super == nil && len(sub.Interfaces) == 0 {
		if isBuiltinFinal(sub.Name) || isBuiltinFinal(target.Name) {
			return sub.Name == target.Name
		}
		return true
	}
	return false
}

func isBuiltinFinal(name string) bool {
	switch name {
	case "java/lang/String", "java/lang/Integer", "java/lang/Long", "java/lang/Boolean",
		"[B", "[Z", "[C", "[S", "[I", "[J", "[F", "[D":
		return true
	}
	return false
}

const (
	fkObject = iota
	fkBoolean
	fkByte
	fkChar
	fkShort
	fkInt
	fkLong
	fkFloat
	fkDouble
)

func narrowField(v uint64, kind int) uint64 {
	switch kind {
	case fkBoolean:
		if v&0xff != 0 {
			return 1
		}
		return 0
	case fkByte:
		return uint64(uint32(int32(int8(v))))
	case fkChar:
		return uint64(uint16(v))
	case fkShort:
		return uint64(uint32(int32(int16(v))))
	case fkInt, fkFloat:
		return uint64(uint32(v))
	}
	return v
}

// fieldBits converts a stored field value to what the guest gets in a register.
// A uint64 is one the guest wrote (raw bits, or a handle); anything else was set
// by the host through dvm.Object.SetField.
func (e *Emulator) fieldBits(v any, sig string, kind int) uint64 {
	if raw, ok := v.(uint64); ok {
		return raw
	}
	if kind == fkObject {
		switch o := v.(type) {
		case nil:
			return 0
		case dvm.Ref:
			return uint64(o)
		case *dvm.Object:
			return e.local(e.vm.Box(o))
		}
		// sig is "Class->name:type".
		typ := sig[strings.LastIndexByte(sig, ':')+1:]
		if n := len(typ); n > 2 && typ[0] == 'L' && typ[n-1] == ';' {
			typ = typ[1 : n-1]
		}
		return e.local(e.vm.NewObject(e.vm.ResolveClass(typ), v))
	}
	rv := reflect.ValueOf(v)
	var i int64
	var f float64
	switch {
	case rv.Kind() == reflect.Bool:
		if rv.Bool() {
			i = 1
		}
		f = float64(i)
	case rv.CanInt():
		i = rv.Int()
		f = float64(i)
	case rv.CanUint():
		i = int64(rv.Uint())
		f = float64(rv.Uint())
	case rv.CanFloat():
		f = rv.Float()
		i = int64(f)
	default:
		return 0
	}
	switch kind {
	case fkFloat:
		return uint64(math.Float32bits(float32(f)))
	case fkDouble:
		return math.Float64bits(f)
	}
	return uint64(i)
}

func (e *Emulator) getField(obj *dvm.Object, sig string, kind int) uint64 {
	if v, ok := obj.Field(sig); ok {
		return narrowField(e.fieldBits(v, sig, kind), kind)
	}
	j := e.vm.Jni()
	switch kind {
	case fkObject:
		if o := j.GetObjectField(e.vm, obj, sig); o != nil {
			return e.local(e.vm.Box(o))
		}
	case fkBoolean:
		if j.GetBooleanField(e.vm, obj, sig) {
			return 1
		}
	case fkLong:
		return uint64(j.GetLongField(e.vm, obj, sig))
	case fkFloat:
		return uint64(math.Float32bits(j.GetFloatField(e.vm, obj, sig)))
	case fkDouble:
		return math.Float64bits(j.GetDoubleField(e.vm, obj, sig))
	case fkByte, fkChar, fkShort, fkInt:
		return narrowField(uint64(uint32(j.GetIntField(e.vm, obj, sig))), kind)
	}
	return 0
}

func (e *Emulator) setField(obj *dvm.Object, sig string, kind int, raw uint64) {
	obj.SetField(sig, raw)
	j := e.vm.Jni()
	switch kind {
	case fkObject:
		e.keepRef(dvm.Ref(int32(raw)))
		j.SetObjectField(e.vm, obj, sig, e.vm.Deref(dvm.Ref(int32(raw))))
	case fkBoolean:
		j.SetBooleanField(e.vm, obj, sig, raw&0xff != 0)
	case fkByte, fkChar, fkShort, fkInt:
		j.SetIntField(e.vm, obj, sig, int32(uint32(raw)))
	case fkLong:
		j.SetLongField(e.vm, obj, sig, int64(raw))
	case fkFloat:
		j.SetFloatField(e.vm, obj, sig, math.Float32frombits(uint32(raw)))
	case fkDouble:
		j.SetDoubleField(e.vm, obj, sig, math.Float64frombits(raw))
	}
}

func (e *Emulator) getStaticField(cls *dvm.Class, sig string, kind int) uint64 {
	if raw, ok := e.staticFields[sig]; ok {
		return narrowField(raw, kind)
	}
	j := e.vm.Jni()
	switch kind {
	case fkObject:
		if o := j.GetStaticObjectField(e.vm, cls, sig); o != nil {
			return e.local(e.vm.Box(o))
		}
	case fkBoolean:
		if j.GetStaticBooleanField(e.vm, cls, sig) {
			return 1
		}
	case fkLong:
		return uint64(j.GetStaticLongField(e.vm, cls, sig))
	case fkFloat:
		return uint64(math.Float32bits(j.GetStaticFloatField(e.vm, cls, sig)))
	case fkDouble:
		return math.Float64bits(j.GetStaticDoubleField(e.vm, cls, sig))
	case fkByte, fkChar, fkShort, fkInt:
		return narrowField(uint64(uint32(j.GetStaticIntField(e.vm, cls, sig))), kind)
	}
	return 0
}

func (e *Emulator) setStaticField(cls *dvm.Class, sig string, kind int, raw uint64) {
	e.staticFields[sig] = raw
	j := e.vm.Jni()
	switch kind {
	case fkObject:
		e.keepRef(dvm.Ref(int32(raw)))
		j.SetStaticObjectField(e.vm, cls, sig, e.vm.Deref(dvm.Ref(int32(raw))))
	case fkBoolean:
		j.SetStaticBooleanField(e.vm, cls, sig, raw&0xff != 0)
	case fkByte, fkChar, fkShort, fkInt:
		j.SetStaticIntField(e.vm, cls, sig, int32(uint32(raw)))
	case fkLong:
		j.SetStaticLongField(e.vm, cls, sig, int64(raw))
	}
}

func (e *Emulator) fieldInfo(b emu.Backend) (*dvm.Object, string) {
	obj := e.vm.Deref(dvm.Ref(int32(e.jarg(b, 1))))
	fr := e.fields[dvm.Ref(int32(e.jarg(b, 2)))]
	if obj == nil || fr == nil {
		return nil, ""
	}
	return obj, fr.cls.Name + "->" + fr.f.Name + ":" + fr.f.Sig
}

func (e *Emulator) staticFieldInfo(b emu.Backend) (*dvm.Class, string) {
	fr := e.fields[dvm.Ref(int32(e.jarg(b, 2)))]
	if fr == nil {
		return e.derefClass(e.jarg(b, 1)), ""
	}
	return fr.cls, fr.cls.Name + "->" + fr.f.Name + ":" + fr.f.Sig
}

func (e *Emulator) classAllowed(name string) bool {
	if e.classFilter == nil {
		return true
	}
	return e.classFilter[name]
}

func (e *Emulator) gstr(ref uint64) string {
	if o := e.vm.Deref(dvm.Ref(int32(ref))); o != nil {
		if s, ok := o.Value.(string); ok {
			return s
		}
	}
	return ""
}

func (e *Emulator) classRef(name string) dvm.Ref {
	if r, ok := e.classRefs[name]; ok {
		return r
	}
	cls := e.vm.ResolveClass(name)
	r := e.vm.NewObject(e.classMeta, cls)
	e.classRefs[name] = r
	return r
}

func (e *Emulator) derefClass(ref uint64) *dvm.Class {
	o := e.vm.Deref(dvm.Ref(int32(ref)))
	if o == nil {
		return nil
	}
	if c, ok := o.Value.(*dvm.Class); ok {
		return c
	}
	return nil
}
