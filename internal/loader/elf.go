// Package loader parses an Android ARM64 ELF shared object into a backend-
// agnostic load plan: segments to map, relocations to apply, symbols to
// export/import, and init functions to run. It is the data layer of the
// dynamic linker — applying the plan against guest memory lives in the linker
// once a CPU backend is wired up. Pure stdlib (debug/elf), no cgo.
package loader

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"sort"
)

// Segment is one PT_LOAD region copied into guest memory at Vaddr+base.
type Segment struct {
	Vaddr   uint64
	FileSz  uint64
	MemSz   uint64 // MemSz>FileSz => zero-fill (.bss)
	Off     uint64
	Flags   elf.ProgFlag // R/W/X
	Aligned uint64       // page-aligned size
}

// Reloc is one dynamic relocation entry (RELA form).
type Reloc struct {
	Offset uint64 // where to patch (image-relative)
	Type   elf.R_AARCH64
	Sym    uint32 // index into dynamic symbol table (0 = none)
	Addend int64
}

// Sym is a dynamic symbol (imported when Undef, else exported).
type Sym struct {
	Name  string
	Value uint64
	Size  uint64
	Undef bool
	// Absolute marks SHN_ABS symbols, whose Value is a literal constant rather
	// than an image-relative address — adding the load bias to one is wrong.
	// Version pseudo-symbols ("LIBC", "LIBC_PRIVATE") are the common case.
	Absolute bool
	Bind     elf.SymBind
	Type     elf.SymType
}

// AddrSym is a pre-sorted address-to-symbol entry used for O(log N)
// deterministic reverse lookup (including local .symtab symbols when present).
type AddrSym struct {
	Offset uint64
	Size   uint64
	Name   string
	bind   elf.SymBind
}

// Image is the parsed, ready-to-map representation of one .so.
type Image struct {
	Path          string
	Machine       elf.Machine
	Segments      []Segment
	Relocs        []Reloc
	Syms          []Sym // indexed identically to ELF .dynsym
	AddrSyms      []AddrSym
	Imports       []string
	Exports       map[string]uint64 // name -> image-relative addr
	InitArray     []uint64          // RAW .init_array contents (often all 0 on AArch64 — RELA addends hold the real pointers; read post-relocation from memory instead)
	InitArrayAddr uint64            // image-relative vaddr of .init_array
	InitArrayLen  int               // number of entries
	Init          uint64            // DT_INIT (0 if none)
	Soname        string            // DT_SONAME (if present)
	Needed        []string
	LoadSpan      uint64 // total virtual span to reserve
	raw           []byte // cached file image to avoid re-reading on Apply
}

// exportable reports whether a defined dynamic symbol belongs in Exports, i.e.
// whether its Value is an image-relative address another module may bind to.
//
// Three kinds get filtered out, all of which used to be exported and then had
// the load bias added to them:
//
//   - SHN_ABS: version pseudo-symbols like "LIBC"/"LIBC_PRIVATE", whose value is
//     a constant (usually 0, so they registered as base+0);
//   - STB_LOCAL: not externally visible by definition;
//   - STT_TLS: the value is an offset into the TLS block, not the image.
func exportable(bind elf.SymBind, typ elf.SymType, absolute bool) bool {
	if absolute || typ == elf.STT_TLS {
		return false
	}
	return bind == elf.STB_GLOBAL || bind == elf.STB_WEAK
}

// Parse reads the ELF from disk and builds the Image. base is not applied here;
// all addresses are image-relative (load bias added at map time).
func Parse(path string) (*Image, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseBytes(path, raw)
}

// ParseBytes parses an ELF shared object from an in-memory byte slice.
func ParseBytes(path string, raw []byte) (*Image, error) {
	f, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer f.Close()

	img := &Image{
		Path:    path,
		Machine: f.Machine,
		Exports: map[string]uint64{},
		raw:     raw,
	}
	img.Needed, _ = f.DynString(elf.DT_NEEDED)
	if sn, _ := f.DynString(elf.DT_SONAME); len(sn) > 0 {
		img.Soname = sn[0]
	}

	var maxEnd uint64
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD {
			continue
		}
		seg := Segment{
			Vaddr: p.Vaddr, FileSz: p.Filesz, MemSz: p.Memsz,
			Off: p.Off, Flags: p.Flags, Aligned: pageUp(p.Vaddr+p.Memsz) - pageDown(p.Vaddr),
		}
		img.Segments = append(img.Segments, seg)
		if end := p.Vaddr + p.Memsz; end > maxEnd {
			maxEnd = end
		}
	}
	img.LoadSpan = pageUp(maxEnd)

	// Dynamic symbols (index-aligned with relocation r_sym).
	dyn, err := f.DynamicSymbols()
	if err == nil {
		// debug/elf drops the null symbol at index 0; r_sym indexes the real
		// table, so prepend a placeholder to realign.
		img.Syms = append(img.Syms, Sym{Name: ""})
		for _, s := range dyn {
			undef := s.Section == elf.SHN_UNDEF
			bind, typ := elf.ST_BIND(s.Info), elf.ST_TYPE(s.Info)
			abs := s.Section == elf.SHN_ABS
			img.Syms = append(img.Syms, Sym{
				Name: s.Name, Value: s.Value, Size: s.Size, Undef: undef,
				Absolute: abs, Bind: bind, Type: typ,
			})
			switch {
			case s.Name == "":
			case undef:
				img.Imports = append(img.Imports, s.Name)
			case exportable(bind, typ, abs):
				img.Exports[s.Name] = s.Value
				img.AddrSyms = append(img.AddrSyms, AddrSym{Offset: s.Value, Size: s.Size, Name: s.Name, bind: bind})
			}
		}
	}
	// Also harvest local function/object symbols from .symtab when unstripped,
	// strictly for reverse diagnostics (Exports stays strictly .dynsym).
	if symtab, err := f.Symbols(); err == nil {
		for _, s := range symtab {
			if s.Name == "" || s.Section == elf.SHN_UNDEF || s.Section == elf.SHN_ABS {
				continue
			}
			typ := elf.ST_TYPE(s.Info)
			if typ != elf.STT_FUNC && typ != elf.STT_OBJECT && typ != elf.STT_NOTYPE {
				continue
			}
			// Filter AArch64 mapping symbols ($x, $d, $x.1, ...).
			if s.Name[0] == '$' {
				continue
			}
			img.AddrSyms = append(img.AddrSyms, AddrSym{
				Offset: s.Value, Size: s.Size, Name: s.Name, bind: elf.ST_BIND(s.Info),
			})
		}
	}
	img.AddrSyms = dedupeAddrSyms(img.AddrSyms)

	// Relocations: parse each section manually (we need r_sym + type). Beyond
	// plain SHT_RELA this must cover the compressed encodings the NDK emits by
	// default — see packed.go. Skipping them is silent: the library loads with
	// its relative relocations unapplied.
	implicit := implicitAddendFunc(f)
	for _, sec := range f.Sections {
		switch sec.Type {
		case elf.SHT_RELA, elf.SHT_REL, shtAndroidRela, shtAndroidRel, shtRelr, shtAndroidRelr:
		default:
			continue // don't pay sec.Data() on .text and friends
		}
		data, err := sec.Data()
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", sec.Name, err)
		}
		switch sec.Type {
		case elf.SHT_RELA:
			for off := 0; off+24 <= len(data); off += 24 {
				rOff := binary.LittleEndian.Uint64(data[off:])
				rInfo := binary.LittleEndian.Uint64(data[off+8:])
				rAdd := int64(binary.LittleEndian.Uint64(data[off+16:]))
				img.Relocs = append(img.Relocs, Reloc{
					Offset: rOff,
					Type:   elf.R_AARCH64(rInfo & 0xffffffff),
					Sym:    uint32(rInfo >> 32),
					Addend: rAdd,
				})
			}
		case shtAndroidRela, shtAndroidRel:
			var impl func(uint64) int64
			if sec.Type == shtAndroidRel {
				impl = implicit
			}
			rs, err := decodeAPS2(data, impl)
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", sec.Name, err)
			}
			img.Relocs = append(img.Relocs, rs...)
		case shtRelr, shtAndroidRelr:
			img.Relocs = append(img.Relocs, decodeRELR(data, implicit)...)
		case elf.SHT_REL:
			img.Relocs = append(img.Relocs, decodeREL(data, implicit)...)
		}
	}
	// Fallback for section-header-stripped ELFs: read relocation tables from PT_DYNAMIC.
	if len(img.Relocs) == 0 {
		if err := parseDynamicRelocs(f, img, implicit); err != nil {
			return nil, err
		}
	}

	// init_array
	if v, err := f.DynValue(elf.DT_INIT); err == nil && len(v) > 0 {
		img.Init = v[0]
	}
	for _, sec := range f.Sections {
		if sec.Type == elf.SHT_INIT_ARRAY {
			img.InitArrayAddr = sec.Addr
			img.InitArrayLen = int(sec.Size / 8)
			data, err := sec.Data()
			if err != nil {
				return nil, err
			}
			for off := 0; off+8 <= len(data); off += 8 {
				img.InitArray = append(img.InitArray, binary.LittleEndian.Uint64(data[off:]))
			}
		}
	}
	// Fallback for section-header-stripped ELFs: DT_INIT_ARRAY + DT_INIT_ARRAYSZ.
	if img.InitArrayLen == 0 {
		if va, err := f.DynValue(elf.DT_INIT_ARRAY); err == nil && len(va) > 0 && va[0] != 0 {
			if sz, err := f.DynValue(elf.DT_INIT_ARRAYSZ); err == nil && len(sz) > 0 && sz[0] >= 8 {
				img.InitArrayAddr = va[0]
				img.InitArrayLen = int(sz[0] / 8)
				if data := readVaddr(f, va[0], sz[0]); len(data) >= 8 {
					for off := 0; off+8 <= len(data); off += 8 {
						img.InitArray = append(img.InitArray, binary.LittleEndian.Uint64(data[off:]))
					}
				}
			}
		}
	}
	return img, nil
}

func bindRank(b elf.SymBind) int {
	switch b {
	case elf.STB_GLOBAL:
		return 0
	case elf.STB_WEAK:
		return 1
	default:
		return 2
	}
}

func dedupeAddrSyms(in []AddrSym) []AddrSym {
	if len(in) == 0 {
		return nil
	}
	sort.Slice(in, func(i, j int) bool {
		if in[i].Offset != in[j].Offset {
			return in[i].Offset < in[j].Offset
		}
		ri, rj := bindRank(in[i].bind), bindRank(in[j].bind)
		if ri != rj {
			return ri < rj
		}
		return in[i].Name < in[j].Name
	})
	out := in[:0]
	for _, s := range in {
		if len(out) > 0 && out[len(out)-1].Offset == s.Offset {
			continue
		}
		out = append(out, s)
	}
	return out
}

// ResolveAddr finds the nearest symbol at or before image-relative offset rel
// in O(log N) time.
func (img *Image) ResolveAddr(rel uint64) (name string, symOff uint64, ok bool) {
	if len(img.AddrSyms) == 0 {
		// Fallback for manually-constructed Images in unit tests.
		for n, off := range img.Exports {
			if off <= rel && (!ok || off > symOff || (off == symOff && n < name)) {
				name, symOff, ok = n, off, true
			}
		}
		return
	}
	idx := sort.Search(len(img.AddrSyms), func(i int) bool {
		return img.AddrSyms[i].Offset > rel
	})
	if idx == 0 {
		return "", 0, false
	}
	s := img.AddrSyms[idx-1]
	return s.Name, s.Offset, true
}

func readVaddr(f *elf.File, vaddr, size uint64) []byte {
	if size == 0 || size > 64<<20 {
		return nil
	}
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || vaddr < p.Vaddr || vaddr+size > p.Vaddr+p.Filesz {
			continue
		}
		buf := make([]byte, size)
		if _, err := p.ReadAt(buf, int64(vaddr-p.Vaddr)); err != nil {
			return nil
		}
		return buf
	}
	return nil
}

const (
	dtAndroidRel    elf.DynTag = 0x6000000f
	dtAndroidRelSz  elf.DynTag = 0x60000010
	dtAndroidRela   elf.DynTag = 0x60000011
	dtAndroidRelaSz elf.DynTag = 0x60000012
	dtAndroidRelr   elf.DynTag = 0x6fffe000
	dtAndroidRelrSz elf.DynTag = 0x6fffe001
	dtRelr          elf.DynTag = 36
	dtRelrSz        elf.DynTag = 35
)

func parseDynamicRelocs(f *elf.File, img *Image, implicit func(uint64) int64) error {
	dynRange := func(addrTag, szTag elf.DynTag) []byte {
		a, err1 := f.DynValue(addrTag)
		s, err2 := f.DynValue(szTag)
		if err1 != nil || err2 != nil || len(a) == 0 || len(s) == 0 || a[0] == 0 || s[0] == 0 {
			return nil
		}
		return readVaddr(f, a[0], s[0])
	}
	appendRela := func(data []byte) {
		for off := 0; off+24 <= len(data); off += 24 {
			rOff := binary.LittleEndian.Uint64(data[off:])
			rInfo := binary.LittleEndian.Uint64(data[off+8:])
			rAdd := int64(binary.LittleEndian.Uint64(data[off+16:]))
			img.Relocs = append(img.Relocs, Reloc{
				Offset: rOff,
				Type:   elf.R_AARCH64(rInfo & 0xffffffff),
				Sym:    uint32(rInfo >> 32),
				Addend: rAdd,
			})
		}
	}
	if d := dynRange(elf.DT_RELA, elf.DT_RELASZ); len(d) > 0 {
		appendRela(d)
	}
	if d := dynRange(elf.DT_REL, elf.DT_RELSZ); len(d) > 0 {
		img.Relocs = append(img.Relocs, decodeREL(d, implicit)...)
	}
	if d := dynRange(dtAndroidRela, dtAndroidRelaSz); len(d) > 0 {
		rs, err := decodeAPS2(d, nil)
		if err != nil {
			return err
		}
		img.Relocs = append(img.Relocs, rs...)
	}
	if d := dynRange(dtAndroidRel, dtAndroidRelSz); len(d) > 0 {
		rs, err := decodeAPS2(d, implicit)
		if err != nil {
			return err
		}
		img.Relocs = append(img.Relocs, rs...)
	}
	if d := dynRange(dtRelr, dtRelrSz); len(d) > 0 {
		img.Relocs = append(img.Relocs, decodeRELR(d, implicit)...)
	}
	if d := dynRange(dtAndroidRelr, dtAndroidRelrSz); len(d) > 0 {
		img.Relocs = append(img.Relocs, decodeRELR(d, implicit)...)
	}
	if d := dynRange(elf.DT_JMPREL, elf.DT_PLTRELSZ); len(d) > 0 {
		pltRel, _ := f.DynValue(elf.DT_PLTREL)
		if len(pltRel) > 0 && elf.DynTag(pltRel[0]) == elf.DT_REL {
			img.Relocs = append(img.Relocs, decodeREL(d, implicit)...)
		} else {
			appendRela(d)
		}
	}
	return nil
}

// RelocHistogram counts relocations by type — the linker only needs to
// implement the types that actually appear.
func (img *Image) RelocHistogram() map[elf.R_AARCH64]int {
	h := map[elf.R_AARCH64]int{}
	for _, r := range img.Relocs {
		h[r.Type]++
	}
	return h
}

// SymbolReloc reports relocations that require resolving an imported symbol
// (GLOB_DAT/JUMP_SLOT/ABS64 with a named undef symbol). These are the only
// ones whose count is bounded by the import surface.
func (img *Image) SymbolRelocCount() int {
	n := 0
	for _, r := range img.Relocs {
		if r.Sym != 0 && int(r.Sym) < len(img.Syms) && img.Syms[r.Sym].Undef {
			n++
		}
	}
	return n
}

func pageUp(x uint64) uint64   { return (x + 0xfff) &^ 0xfff }
func pageDown(x uint64) uint64 { return x &^ 0xfff }
