package dvm

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

// DEX (Dalvik EXecutable) and APK metadata loader. It parses a classes.dex (or
// every classes*.dex inside an .apk/.jar/.zip archive) and registers its
// classes, superclasses, implemented interfaces, methods, and fields into the
// VM so FindClass / GetMethodID / GetFieldID / IsInstanceOf / IsAssignableFrom
// resolve against real APK metadata.

const (
	dexNoIndex   = 0xffffffff
	dexAccStatic = 0x0008
)

// LoadDexFile parses a .dex file OR an .apk/.jar/.zip archive containing
// classes*.dex entries, and registers all discovered classes/methods/fields.
// Returns the total number of class definitions loaded.
func (vm *VM) LoadDexFile(filePath string) (int, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return 0, err
	}
	if len(data) >= 4 && string(data[:4]) == "PK\x03\x04" {
		return vm.LoadApk(data)
	}
	return vm.LoadDex(data)
}

// LoadApk parses every classes*.dex entry inside an in-memory APK/ZIP archive.
func (vm *VM) LoadApk(apkBytes []byte) (int, error) {
	zr, err := zip.NewReader(bytes.NewReader(apkBytes), int64(len(apkBytes)))
	if err != nil {
		return 0, fmt.Errorf("dex: open apk zip: %w", err)
	}
	total, found := 0, 0
	for _, f := range zr.File {
		base := path.Base(f.Name)
		if f.Name != base || !strings.HasPrefix(base, "classes") || !strings.HasSuffix(base, ".dex") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return total, err
		}
		dexBytes, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			return total, err
		}
		n, err := vm.LoadDex(dexBytes)
		if err != nil {
			return total, fmt.Errorf("dex (%s): %w", f.Name, err)
		}
		total += n
		found++
	}
	if found == 0 {
		return 0, fmt.Errorf("dex: no classes*.dex found in archive")
	}
	return total, nil
}

// LoadDex parses raw .dex bytes and registers classes/methods/fields.
func (vm *VM) LoadDex(d []byte) (n int, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("dex: malformed (%v)", r)
		}
	}()
	if len(d) < 112 || string(d[0:4]) != "dex\n" {
		return 0, fmt.Errorf("dex: bad magic")
	}
	le := binary.LittleEndian
	u32 := func(off uint32) uint32 { return le.Uint32(d[off:]) }

	stringIdsOff := u32(60)
	typeIdsOff := u32(68)
	protoIdsOff := u32(76)
	fieldIdsSize, fieldIdsOff := u32(80), u32(84)
	methodIdsSize, methodIdsOff := u32(88), u32(92)
	classDefsSize, classDefsOff := u32(96), u32(100)

	uleb := func(p uint32) (uint32, uint32) {
		var v uint32
		var shift uint
		for {
			b := d[p]
			p++
			v |= uint32(b&0x7f) << shift
			if b&0x80 == 0 {
				break
			}
			shift += 7
		}
		return v, p
	}
	str := func(idx uint32) string {
		off := u32(stringIdsOff + idx*4)
		_, p := uleb(off)
		start := p
		for d[p] != 0 {
			p++
		}
		return string(d[start:p])
	}
	typeDesc := func(typeIdx uint32) string { return str(u32(typeIdsOff + typeIdx*4)) }
	descToName := func(s string) string {
		if len(s) > 2 && s[0] == 'L' && s[len(s)-1] == ';' {
			return s[1 : len(s)-1]
		}
		return s
	}
	protoSig := func(protoIdx uint32) string {
		base := protoIdsOff + protoIdx*12
		retIdx := u32(base + 4)
		paramsOff := u32(base + 8)
		var b strings.Builder
		b.WriteByte('(')
		if paramsOff != 0 {
			cnt := u32(paramsOff)
			for i := uint32(0); i < cnt; i++ {
				ti := uint32(le.Uint16(d[paramsOff+4+i*2:]))
				b.WriteString(typeDesc(ti))
			}
		}
		b.WriteByte(')')
		b.WriteString(typeDesc(retIdx))
		return b.String()
	}

	type fieldMeta struct {
		cls      *Class
		name, ty string
	}
	type methodMeta struct {
		cls       *Class
		name, sig string
	}

	fields := make([]fieldMeta, fieldIdsSize)
	for i := uint32(0); i < fieldIdsSize; i++ {
		base := fieldIdsOff + i*8
		clsIdx := uint32(le.Uint16(d[base:]))
		typeIdx := uint32(le.Uint16(d[base+2:]))
		nameIdx := u32(base + 4)
		cls := vm.ResolveClass(descToName(typeDesc(clsIdx)))
		nm, ty := str(nameIdx), typeDesc(typeIdx)
		cls.FieldID(vm, nm, ty, false)
		fields[i] = fieldMeta{cls: cls, name: nm, ty: ty}
	}

	methods := make([]methodMeta, methodIdsSize)
	for i := uint32(0); i < methodIdsSize; i++ {
		base := methodIdsOff + i*8
		clsIdx := uint32(le.Uint16(d[base:]))
		protoIdx := uint32(le.Uint16(d[base+2:]))
		nameIdx := u32(base + 4)
		cls := vm.ResolveClass(descToName(typeDesc(clsIdx)))
		nm, sg := str(nameIdx), protoSig(protoIdx)
		cls.MethodID(vm, nm, sg, false)
		methods[i] = methodMeta{cls: cls, name: nm, sig: sg}
	}

	// Class definitions: superclass, implemented interfaces, and ACC_STATIC flags.
	for i := uint32(0); i < classDefsSize; i++ {
		base := classDefsOff + i*32
		clsIdx := u32(base)
		superIdx := u32(base + 8)
		ifacesOff := u32(base + 12)
		classDataOff := u32(base + 24)

		cls := vm.ResolveClass(descToName(typeDesc(clsIdx)))
		if superIdx != dexNoIndex {
			cls.Super = vm.ResolveClass(descToName(typeDesc(superIdx)))
		}
		if ifacesOff != 0 {
			cnt := u32(ifacesOff)
			for k := uint32(0); k < cnt; k++ {
				ti := uint32(le.Uint16(d[ifacesOff+4+k*2:]))
				iface := vm.ResolveClass(descToName(typeDesc(ti)))
				cls.Interfaces = append(cls.Interfaces, iface)
			}
		}
		if classDataOff != 0 {
			p := classDataOff
			var sFields, iFields, dMethods, vMethods uint32
			sFields, p = uleb(p)
			iFields, p = uleb(p)
			dMethods, p = uleb(p)
			vMethods, p = uleb(p)

			var fIdx uint32
			for k := uint32(0); k < sFields; k++ {
				var diff uint32
				diff, p = uleb(p)
				_, p = uleb(p) // access_flags (static_fields are always static)
				fIdx += diff
				if fIdx < uint32(len(fields)) {
					fm := fields[fIdx]
					fm.cls.FieldID(vm, fm.name, fm.ty, true)
				}
			}
			fIdx = 0
			for k := uint32(0); k < iFields; k++ {
				var diff uint32
				diff, p = uleb(p)
				_, p = uleb(p)
				fIdx += diff
			}
			readMethods := func(cnt uint32) {
				var mIdx uint32
				for k := uint32(0); k < cnt; k++ {
					var diff, acc uint32
					diff, p = uleb(p)
					acc, p = uleb(p)
					_, p = uleb(p) // code_off
					mIdx += diff
					if mIdx < uint32(len(methods)) && acc&dexAccStatic != 0 {
						mm := methods[mIdx]
						mm.cls.MethodID(vm, mm.name, mm.sig, true)
					}
				}
			}
			readMethods(dMethods)
			readMethods(vMethods)
		}
	}
	return int(classDefsSize), nil
}
