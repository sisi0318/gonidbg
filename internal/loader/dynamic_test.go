package loader

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// stripSectionHeaders returns a copy of an ELF64 image with its section header
// table removed from the ELF header, as packers leave it.
func stripSectionHeaders(raw []byte) []byte {
	cp := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint64(cp[0x28:], 0) // e_shoff
	binary.LittleEndian.PutUint16(cp[0x3c:], 0) // e_shnum
	binary.LittleEndian.PutUint16(cp[0x3e:], 0) // e_shstrndx
	return cp
}

// An ELF without section headers must parse to the same link plan as the
// original. debug/elf finds .dynamic through section headers only, so such a
// file used to load "successfully" with no symbols, no DT_NEEDED, no
// relocations and no initializers.
func TestParseWithoutSectionHeaders(t *testing.T) {
	libs, _ := filepath.Glob("../../assets/android/sdk23/lib64/*.so")
	libs = append(libs, "../../examples/native/native.so")
	for _, path := range libs {
		t.Run(filepath.Base(path), func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Skip(err)
			}
			want, err := ParseBytes(path, raw)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ParseBytes(path, stripSectionHeaders(raw))
			if err != nil {
				t.Fatalf("stripped: %v", err)
			}
			if len(want.Syms) == 0 || len(want.Exports) == 0 {
				t.Fatalf("reference parse is empty (%d syms, %d exports)", len(want.Syms), len(want.Exports))
			}
			if !reflect.DeepEqual(got.Syms, want.Syms) {
				t.Errorf("dynamic symbols differ: %d vs %d", len(got.Syms), len(want.Syms))
			}
			if !reflect.DeepEqual(got.Exports, want.Exports) {
				t.Errorf("exports differ: %d vs %d", len(got.Exports), len(want.Exports))
			}
			if !reflect.DeepEqual(got.Needed, want.Needed) || got.Soname != want.Soname {
				t.Errorf("needed/soname = %v %q, want %v %q", got.Needed, got.Soname, want.Needed, want.Soname)
			}
			if got.Init != want.Init || got.InitArrayAddr != want.InitArrayAddr || got.InitArrayLen != want.InitArrayLen {
				t.Errorf("init = %#x array %#x x%d, want %#x array %#x x%d",
					got.Init, got.InitArrayAddr, got.InitArrayLen, want.Init, want.InitArrayAddr, want.InitArrayLen)
			}
			// Relocations come from different tables (sections vs DT_* ranges),
			// so compare them as a set.
			if g, w := sortedRelocs(got.Relocs), sortedRelocs(want.Relocs); !reflect.DeepEqual(g, w) {
				t.Errorf("relocations differ: %d vs %d", len(g), len(w))
			}
		})
	}
}

func sortedRelocs(in []Reloc) []Reloc {
	out := append([]Reloc(nil), in...)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Offset != b.Offset {
			return a.Offset < b.Offset
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		if a.Sym != b.Sym {
			return a.Sym < b.Sym
		}
		return a.Addend < b.Addend
	})
	return out
}

// With neither section headers nor PT_DYNAMIC there is nothing to link; that
// is an error, not an empty success.
func TestParseRejectsImageWithoutDynamicInfo(t *testing.T) {
	raw, err := os.ReadFile("../../examples/native/native.so")
	if err != nil {
		t.Skip(err)
	}
	cp := stripSectionHeaders(raw)
	phoff := binary.LittleEndian.Uint64(cp[0x20:])
	phentsize := uint64(binary.LittleEndian.Uint16(cp[0x36:]))
	phnum := uint64(binary.LittleEndian.Uint16(cp[0x38:]))
	for i := uint64(0); i < phnum; i++ {
		ph := cp[phoff+i*phentsize:]
		if binary.LittleEndian.Uint32(ph) == 2 { // PT_DYNAMIC -> PT_NULL
			binary.LittleEndian.PutUint32(ph, 0)
		}
	}
	if _, err := ParseBytes("nodyn.so", cp); err == nil || !strings.Contains(err.Error(), "PT_DYNAMIC") {
		t.Errorf("ParseBytes = %v, want an error naming PT_DYNAMIC", err)
	}
}

// A packed-relocation header is a few bytes; the count it declares must not be
// reserved up front. This one claims the maximum and then ends.
func TestPackedRelocHeaderDoesNotPreallocate(t *testing.T) {
	stream := append([]byte("APS2"), 0x80, 0x80, 0x80, 0x08, 0x00) // count = 1<<24, offset = 0
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := decodeAPS2(stream, nil)
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Error("a stream that ends after its header decoded without error")
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 16<<20 {
		t.Errorf("decoding a %d-byte stream allocated %d MiB", len(stream), grew>>20)
	}
}
