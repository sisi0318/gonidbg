package dvm

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"testing"
)

// TestLoadDex parses a real classes.dex and checks classes/methods/fields are
// registered with sane metadata. Provide one via $GONIDBG_TEST_DEX (extract
// classes.dex from any APK); the test skips if unset so it needs no bundled DEX.
func TestLoadDex(t *testing.T) {
	path := os.Getenv("GONIDBG_TEST_DEX")
	if path == "" {
		t.Skip("set GONIDBG_TEST_DEX=/path/to/classes.dex to exercise external DEX")
	}
	vm := NewVM()
	n, err := vm.LoadDexFile(path)
	if err != nil {
		t.Fatalf("LoadDexFile: %v", err)
	}
	if n == 0 {
		t.Fatal("no class definitions parsed")
	}

	withMethods, withFields := 0, 0
	var sample *Class
	for _, c := range vm.Classes() {
		if len(c.Methods()) > 0 {
			withMethods++
			if sample == nil {
				sample = c
			}
		}
		if len(c.Fields()) > 0 {
			withFields++
		}
	}
	if withMethods == 0 {
		t.Fatal("no class registered any methods")
	}
	if _, ok := vm.LookupClass("java/lang/Object"); !ok {
		t.Fatal("java/lang/Object not present in parsed metadata")
	}
	sig := sample.Methods()[0].Sig
	if len(sig) == 0 || sig[0] != '(' {
		t.Fatalf("method sig %q does not look like a JNI descriptor", sig)
	}
	t.Logf("dex ok: %d class defs, %d classes registered (%d with methods, %d with fields); sample %s.%s%s",
		n, len(vm.Classes()), withMethods, withFields, sample.Name, sample.Methods()[0].Name, sig)
}

// buildSyntheticDex constructs a minimal, spec-valid Dalvik DEX image defining
// `classDesc` extending `Ljava/lang/Object;`, implementing `Ljava/io/Serializable;`,
// with one static int field `TAG`, one instance String field `name`, one static
// method `sign(Ljava/lang/String;I)[B`, and one virtual method `id()I`.
func buildSyntheticDex(classDesc string) []byte {
	strs := []string{
		"I",
		"IL",
		"Ljava/io/Serializable;",
		"Ljava/lang/Object;",
		"Ljava/lang/String;",
		classDesc,
		"TAG",
		"[B",
		"id",
		"name",
		"sign",
	}
	// Type indices into strs:
	// 0: I (0), 1: Serializable (2), 2: Object (3), 3: String (4), 4: classDesc (5), 5: [B (7)
	types := []uint32{0, 2, 3, 4, 5, 7}

	var buf bytes.Buffer
	buf.Write(make([]byte, 112)) // 0x70-byte DEX header placeholder

	align4 := func() {
		for buf.Len()%4 != 0 {
			buf.WriteByte(0)
		}
	}
	putU32 := func(v uint32) {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], v)
		buf.Write(b[:])
	}
	putU16 := func(v uint16) {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], v)
		buf.Write(b[:])
	}

	// String data items (ULEB128 utf16_size + MUTF-8 bytes + NUL).
	strDataOffs := make([]uint32, len(strs))
	for i, s := range strs {
		strDataOffs[i] = uint32(buf.Len())
		buf.WriteByte(byte(len(s))) // all < 128 ASCII chars
		buf.WriteString(s)
		buf.WriteByte(0)
	}
	align4()

	// string_ids
	stringIdsOff := uint32(buf.Len())
	for _, off := range strDataOffs {
		putU32(off)
	}

	// type_ids
	typeIdsOff := uint32(buf.Len())
	for _, sIdx := range types {
		putU32(sIdx)
	}

	// type_list for sign(String, int) params: [3 (String), 0 (I)]
	signParamsOff := uint32(buf.Len())
	putU32(2)
	putU16(3)
	putU16(0)
	align4()

	// type_list for implemented interfaces: [1 (Serializable)]
	ifacesOff := uint32(buf.Len())
	putU32(1)
	putU16(1)
	align4()

	// proto_ids (12 bytes each):
	// proto 0: (String, I)[B  -> shorty="IL"(1), ret=[B(5), params=signParamsOff
	// proto 1: ()I            -> shorty="I"(0),  ret=I(0),  params=0
	protoIdsOff := uint32(buf.Len())
	putU32(1)
	putU32(5)
	putU32(signParamsOff)
	putU32(0)
	putU32(0)
	putU32(0)

	// field_ids (8 bytes each):
	// field 0: class(4), I(0), "TAG"(6)
	// field 1: class(4), String(3), "name"(9)
	fieldIdsOff := uint32(buf.Len())
	putU16(4)
	putU16(0)
	putU32(6)
	putU16(4)
	putU16(3)
	putU32(9)

	// method_ids (8 bytes each):
	// method 0: class(4), proto 0, "sign"(10)
	// method 1: class(4), proto 1, "id"(8)
	methodIdsOff := uint32(buf.Len())
	putU16(4)
	putU16(0)
	putU32(10)
	putU16(4)
	putU16(1)
	putU32(8)

	// class_data_item:
	// static_fields=1 (field 0, ACC_STATIC=0x08), instance_fields=1 (field 1, 0x01),
	// direct_methods=1 (method 0, ACC_PUBLIC|ACC_STATIC=0x09, code_off=0),
	// virtual_methods=1 (method 1, ACC_PUBLIC=0x01, code_off=0)
	classDataOff := uint32(buf.Len())
	buf.Write([]byte{
		1, 1, 1, 1, // counts
		0, 0x08, // static field idx_diff=0, flags=ACC_STATIC
		1, 0x01, // instance field idx_diff=1, flags=ACC_PUBLIC
		0, 0x09, 0, // direct method idx_diff=0, flags=ACC_PUBLIC|ACC_STATIC, code_off=0
		1, 0x01, 0, // virtual method idx_diff=1, flags=ACC_PUBLIC, code_off=0
	})
	align4()

	// class_defs (32 bytes each):
	// class_idx=4, access=1, superclass_idx=2 (Object), interfaces_off=ifacesOff,
	// source_file=NO_INDEX, annotations=0, class_data_off=classDataOff, static_values=0
	classDefsOff := uint32(buf.Len())
	putU32(4)
	putU32(0x01)
	putU32(2)
	putU32(ifacesOff)
	putU32(dexNoIndex)
	putU32(0)
	putU32(classDataOff)
	putU32(0)

	out := buf.Bytes()
	copy(out[0:8], "dex\n035\x00")
	le := binary.LittleEndian
	le.PutUint32(out[32:], uint32(len(out)))
	le.PutUint32(out[36:], 112)
	le.PutUint32(out[40:], 0x12345678)
	le.PutUint32(out[56:], uint32(len(strs)))
	le.PutUint32(out[60:], stringIdsOff)
	le.PutUint32(out[64:], uint32(len(types)))
	le.PutUint32(out[68:], typeIdsOff)
	le.PutUint32(out[72:], 2)
	le.PutUint32(out[76:], protoIdsOff)
	le.PutUint32(out[80:], 2)
	le.PutUint32(out[84:], fieldIdsOff)
	le.PutUint32(out[88:], 2)
	le.PutUint32(out[92:], methodIdsOff)
	le.PutUint32(out[96:], 1)
	le.PutUint32(out[100:], classDefsOff)
	return out
}

func TestLoadSyntheticDexAndMultiDexApk(t *testing.T) {
	vm := NewVM()
	dex1 := buildSyntheticDex("Lcom/demo/Alpha;")
	n, err := vm.LoadDex(dex1)
	if err != nil || n != 1 {
		t.Fatalf("LoadDex: n=%d, err=%v", n, err)
	}
	alpha, ok := vm.LookupClass("com/demo/Alpha")
	if !ok {
		t.Fatal("com/demo/Alpha not registered")
	}
	if alpha.Super == nil || alpha.Super.Name != "java/lang/Object" {
		t.Fatalf("Super = %v, want java/lang/Object", alpha.Super)
	}
	if len(alpha.Interfaces) != 1 || alpha.Interfaces[0].Name != "java/io/Serializable" {
		t.Fatalf("Interfaces = %v, want [java/io/Serializable]", alpha.Interfaces)
	}

	var sawStaticField, sawStaticMethod bool
	for _, f := range alpha.Fields() {
		if f.Name == "TAG" && f.Sig == "I" && f.Static {
			sawStaticField = true
		}
	}
	for _, m := range alpha.Methods() {
		if m.Name == "sign" && m.Sig == "(Ljava/lang/String;I)[B" && m.Static {
			sawStaticMethod = true
		}
	}
	if !sawStaticField || !sawStaticMethod {
		t.Fatalf("static metadata missing: field=%v method=%v", sawStaticField, sawStaticMethod)
	}

	// Build a multi-dex APK archive with classes.dex + classes2.dex + unrelated entry.
	dex2 := buildSyntheticDex("Lcom/demo/Beta;")
	var apkBuf bytes.Buffer
	zw := zip.NewWriter(&apkBuf)
	w1, _ := zw.Create("classes.dex")
	_, _ = w1.Write(dex1)
	w2, _ := zw.Create("classes2.dex")
	_, _ = w2.Write(dex2)
	w3, _ := zw.Create("assets/ignore.dex") // nested dex must not be treated as top-level classes*.dex
	_, _ = w3.Write([]byte("not-a-dex"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	apkPath := filepath.Join(t.TempDir(), "demo.apk")
	if err := os.WriteFile(apkPath, apkBuf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	vm2 := NewVM()
	total, err := vm2.LoadDexFile(apkPath)
	if err != nil || total != 2 {
		t.Fatalf("LoadDexFile(apk): total=%d, err=%v; want 2", total, err)
	}
	if _, ok := vm2.LookupClass("com/demo/Alpha"); !ok {
		t.Error("Alpha missing from APK multi-dex load")
	}
	if _, ok := vm2.LookupClass("com/demo/Beta"); !ok {
		t.Error("Beta missing from APK multi-dex load")
	}
}

func TestVaListAndVMStateDeepCopy(t *testing.T) {
	vm := NewVM()
	sRef := NewString(vm, "payload")
	bRef := NewByteArray(vm, []byte{1, 2, 3})
	iRef := NewIntArray(vm, []int32{10, 20, 30})
	snap := vm.Snapshot()

	// Mutating the array after Snapshot must not pollute the saved snapshot.
	arr := vm.Deref(iRef).Value.([]int32)
	arr[0] = 999
	vm.Restore(snap)
	restored := vm.Deref(iRef).Value.([]int32)
	if restored[0] != 10 {
		t.Fatalf("int[] snapshot was aliased: got %d, want 10", restored[0])
	}

	neg42 := int32(-42)
	negBig := int64(-9000000000)
	va := NewVaList(vm, []uint64{
		1,
		uint64(uint32(neg42)),
		uint64(negBig),
		uint64(math.Float32bits(3.25)),
		math.Float64bits(-6.5),
		uint64(sRef),
		uint64(bRef),
	})
	if va.Len() != 7 || !va.GetBooleanArg(0) || va.GetIntArg(1) != -42 || va.GetLongArg(2) != -9000000000 {
		t.Fatalf("integer/boolean VaList mismatch")
	}
	if va.GetFloatArg(3) != 3.25 || va.GetDoubleArg(4) != -6.5 {
		t.Fatalf("float/double VaList mismatch: %v, %v", va.GetFloatArg(3), va.GetDoubleArg(4))
	}
	if va.GetStringArg(5) != "payload" || !bytes.Equal(va.GetByteArrayArg(6), []byte{1, 2, 3}) {
		t.Fatalf("object VaList mismatch")
	}
}
