package loader

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
)

// dynInfo answers questions about an ELF's dynamic section.
//
// debug/elf locates .dynamic, .dynsym and .dynstr through the section header
// table. Packers and hardening tools routinely strip that table — the dynamic
// linker never reads it — and for such a file every debug/elf accessor reports
// "nothing there" without an error: no symbols, no DT_NEEDED, no relocations.
// The library then mapped "successfully" with nothing linked. So when there is
// no SHT_DYNAMIC section the table is read from PT_DYNAMIC instead, which is the
// only thing bionic's linker looks at.
type dynInfo struct {
	f      *elf.File
	fromPT bool
	ents   []dynEnt // PT_DYNAMIC entries (fromPT only)
	strtab []byte   // DT_STRTAB contents (fromPT only)
}

type dynEnt struct {
	tag elf.DynTag
	val uint64
}

const (
	maxDynBytes = 1 << 20 // PT_DYNAMIC larger than this is not a real table
	maxDynSyms  = 1 << 20
	symEntSize  = 24 // sizeof(Elf64_Sym)
)

func newDynInfo(f *elf.File) (*dynInfo, error) {
	d := &dynInfo{f: f}
	if f.SectionByType(elf.SHT_DYNAMIC) != nil {
		return d, nil
	}
	var dynProg *elf.Prog
	for _, p := range f.Progs {
		if p.Type == elf.PT_DYNAMIC {
			dynProg = p
			break
		}
	}
	if dynProg == nil {
		if len(f.Sections) == 0 {
			return nil, fmt.Errorf("no section headers and no PT_DYNAMIC segment: not a loadable shared object")
		}
		return d, nil // has sections but is not dynamic; nothing to link
	}
	if f.Class != elf.ELFCLASS64 || f.ByteOrder != binary.LittleEndian {
		return nil, fmt.Errorf("PT_DYNAMIC of a %v %v ELF is not supported", f.Class, f.ByteOrder)
	}
	if dynProg.Filesz > maxDynBytes {
		return nil, fmt.Errorf("PT_DYNAMIC is %d bytes", dynProg.Filesz)
	}
	buf := make([]byte, dynProg.Filesz)
	if _, err := dynProg.ReadAt(buf, 0); err != nil {
		return nil, fmt.Errorf("read PT_DYNAMIC: %w", err)
	}
	d.fromPT = true
	for off := 0; off+16 <= len(buf); off += 16 {
		tag := elf.DynTag(binary.LittleEndian.Uint64(buf[off:]))
		if tag == elf.DT_NULL {
			break
		}
		d.ents = append(d.ents, dynEnt{tag, binary.LittleEndian.Uint64(buf[off+8:])})
	}
	if st, sz := d.value(elf.DT_STRTAB), d.value(elf.DT_STRSZ); st != 0 && sz != 0 {
		d.strtab = readVaddr(f, st, sz)
	}
	return d, nil
}

// values returns every value recorded for tag, in table order.
func (d *dynInfo) values(tag elf.DynTag) []uint64 {
	if !d.fromPT {
		v, _ := d.f.DynValue(tag)
		return v
	}
	var out []uint64
	for _, e := range d.ents {
		if e.tag == tag {
			out = append(out, e.val)
		}
	}
	return out
}

// value returns the first value for tag, or 0.
func (d *dynInfo) value(tag elf.DynTag) uint64 {
	if v := d.values(tag); len(v) > 0 {
		return v[0]
	}
	return 0
}

func (d *dynInfo) str(off uint64) string {
	if off >= uint64(len(d.strtab)) {
		return ""
	}
	s := d.strtab[off:]
	if i := bytes.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	return string(s)
}

// strings returns the string-table entries tag points at (DT_NEEDED, DT_SONAME).
func (d *dynInfo) strings(tag elf.DynTag) []string {
	if !d.fromPT {
		s, _ := d.f.DynString(tag)
		return s
	}
	var out []string
	for _, off := range d.values(tag) {
		out = append(out, d.str(off))
	}
	return out
}

// symbols returns the dynamic symbol table without its null entry at index 0,
// the same shape debug/elf's DynamicSymbols has.
func (d *dynInfo) symbols() ([]elf.Symbol, error) {
	if !d.fromPT {
		return d.f.DynamicSymbols()
	}
	symtab := d.value(elf.DT_SYMTAB)
	if symtab == 0 {
		return nil, nil
	}
	n := d.symCount()
	if n <= 1 {
		return nil, nil
	}
	data := readVaddr(d.f, symtab, uint64(n)*symEntSize)
	if data == nil {
		return nil, fmt.Errorf("dynamic symbol table (%d entries at 0x%x) is not inside a loaded segment", n, symtab)
	}
	syms := make([]elf.Symbol, 0, n-1)
	for i := 1; i < n; i++ {
		e := data[i*symEntSize:]
		syms = append(syms, elf.Symbol{
			Name:    d.str(uint64(binary.LittleEndian.Uint32(e[0:]))),
			Info:    e[4],
			Other:   e[5],
			Section: elf.SectionIndex(binary.LittleEndian.Uint16(e[6:])),
			Value:   binary.LittleEndian.Uint64(e[8:]),
			Size:    binary.LittleEndian.Uint64(e[16:]),
		})
	}
	return syms, nil
}

// symCount works out how many entries the dynamic symbol table has. Without
// section headers nothing states it directly; the hash tables imply it.
func (d *dynInfo) symCount() int {
	n := 0
	switch {
	case d.value(elf.DT_HASH) != 0:
		// SysV hash: { nbucket, nchain, ... } and nchain == number of symbols.
		if h := readVaddr(d.f, d.value(elf.DT_HASH), 8); len(h) == 8 {
			n = int(binary.LittleEndian.Uint32(h[4:]))
		}
	case d.value(elf.DT_GNU_HASH) != 0:
		n = d.gnuHashSymCount(d.value(elf.DT_GNU_HASH))
	}
	if n == 0 {
		// No usable hash table: linkers emit .dynstr right after .dynsym.
		if sym, str := d.value(elf.DT_SYMTAB), d.value(elf.DT_STRTAB); str > sym {
			n = int((str - sym) / symEntSize)
		}
	}
	return min(n, maxDynSyms)
}

// gnuHashSymCount derives the symbol count from a DT_GNU_HASH table: the
// highest symbol index any bucket starts at, followed to the end of its chain.
func (d *dynInfo) gnuHashSymCount(addr uint64) int {
	hdr := readVaddr(d.f, addr, 16)
	if len(hdr) != 16 {
		return 0
	}
	nbuckets := uint64(binary.LittleEndian.Uint32(hdr[0:]))
	symoffset := uint64(binary.LittleEndian.Uint32(hdr[4:]))
	bloomSize := uint64(binary.LittleEndian.Uint32(hdr[8:]))
	if nbuckets == 0 || nbuckets > maxDynSyms || bloomSize > maxDynSyms {
		return 0
	}
	bucketsAt := addr + 16 + bloomSize*8
	buckets := readVaddr(d.f, bucketsAt, nbuckets*4)
	if buckets == nil {
		return 0
	}
	last := uint64(0)
	for i := uint64(0); i < nbuckets; i++ {
		last = max(last, uint64(binary.LittleEndian.Uint32(buckets[i*4:])))
	}
	if last < symoffset {
		return int(symoffset) // every hashed bucket is empty
	}
	chainsAt := bucketsAt + nbuckets*4
	for ; last < maxDynSyms; last++ {
		c := readVaddr(d.f, chainsAt+(last-symoffset)*4, 4)
		if len(c) != 4 {
			return 0
		}
		if binary.LittleEndian.Uint32(c)&1 != 0 { // end of chain
			break
		}
	}
	return int(last) + 1
}
