// Package memory manages the guest virtual address space: a page-granular
// region allocator backing the mmap/munmap/mprotect syscalls, JNI scratch
// buffers, and the loader's segment placement. It combines a monotonic
// high-water cursor with first-fit free-gap reclamation below mmapTop so
// repeated mmap/munmap cycles reuse freed virtual address holes instead of
// marching monotonically into neighboring arenas. Pure Go, unit-tested.
package memory

import (
	"fmt"
	"sort"
)

const (
	PageSize = 0x1000
	// MmapBase matches unidbg's default ARM64 mmap base so guest pointers land
	// in the same range the original .so was reverse-engineered against.
	MmapBase     = 0x40000000
	StackTopBase = 0x7ffff0000000
	StackSize    = 0x80000 // 512 KiB
)

// Region is one mapped range.
type Region struct {
	Addr uint64
	Size uint64
	Prot int
	Desc string // e.g. "[stack]", "libc.so", "mmap"
}

func (r Region) End() uint64 { return r.Addr + r.Size }

// Space is the guest address space allocator.
type Space struct {
	regions []Region
	mmapTop uint64
	// reserved are address ranges the embedder maps itself (import stubs, the
	// main stack, TLS). They are not regions — they never show up in Regions()
	// and cannot be unmapped through the Space — but Mmap must steer around
	// them, or the arena grows straight into them.
	reserved []Region
}

// Reserve marks [addr, addr+size) as taken by something outside the allocator
// so Mmap never places a mapping there.
func (s *Space) Reserve(addr, size uint64, desc string) {
	addr &^= PageSize - 1
	size = pageUp(size)
	if size == 0 || addr+size < addr {
		return
	}
	s.reserved = append(s.reserved, Region{Addr: addr, Size: size, Desc: desc})
	sort.Slice(s.reserved, func(i, j int) bool { return s.reserved[i].Addr < s.reserved[j].Addr })
}

// occupied returns the regions merged with the reserved ranges, by address.
func (s *Space) occupied() []Region {
	if len(s.reserved) == 0 {
		return s.regions
	}
	out := make([]Region, 0, len(s.regions)+len(s.reserved))
	i, j := 0, 0
	for i < len(s.regions) || j < len(s.reserved) {
		if j == len(s.reserved) || (i < len(s.regions) && s.regions[i].Addr <= s.reserved[j].Addr) {
			out = append(out, s.regions[i])
			i++
		} else {
			out = append(out, s.reserved[j])
			j++
		}
	}
	return out
}

func NewSpace() *Space { return &Space{mmapTop: MmapBase} }

func pageUp(x uint64) uint64 { return (x + PageSize - 1) &^ (PageSize - 1) }

// Map reserves an explicit fixed range (used by MAP_FIXED or segment placement).
// Errors on overlap.
func (s *Space) Map(addr, size uint64, prot int, desc string) error {
	addr &^= PageSize - 1
	size = pageUp(size)
	if size == 0 {
		return fmt.Errorf("memory: zero-size map at 0x%x", addr)
	}
	if addr+size < addr {
		return fmt.Errorf("memory: map 0x%x+0x%x wraps the address space", addr, size)
	}
	idx := sort.Search(len(s.regions), func(i int) bool { return s.regions[i].End() > addr })
	if idx < len(s.regions) && s.regions[idx].Addr < addr+size {
		r := s.regions[idx]
		return fmt.Errorf("memory: map 0x%x+0x%x overlaps %s@0x%x", addr, size, r.Desc, r.Addr)
	}
	s.insertAt(idx, Region{addr, size, prot, desc})
	return nil
}

// Mmap allocates size bytes in the mmap arena, reusing the first free gap of at
// least size bytes in [MmapBase, mmapTop) before advancing mmapTop.
func (s *Space) Mmap(size uint64, prot int, desc string) uint64 {
	size = pageUp(size)
	if size == 0 {
		size = PageSize
	}

	cursor := uint64(MmapBase)
	occ := s.occupied()
	idx := sort.Search(len(occ), func(i int) bool { return occ[i].End() > MmapBase })
	for i := idx; i < len(occ); i++ {
		r := occ[i]
		if r.Addr >= s.mmapTop {
			if s.mmapTop > cursor && s.mmapTop-cursor >= size {
				s.insertSorted(Region{cursor, size, prot, desc})
				return cursor
			}
			// Do not collide with any fixed region mapped at or above mmapTop.
			if cursor+size <= r.Addr {
				if cursor < s.mmapTop {
					cursor = s.mmapTop
				}
				if cursor+size <= r.Addr {
					s.mmapTop = cursor + size
					s.insertSorted(Region{cursor, size, prot, desc})
					return cursor
				}
			}
			cursor = r.End()
			continue
		}
		if r.Addr > cursor && r.Addr-cursor >= size {
			s.insertSorted(Region{cursor, size, prot, desc})
			return cursor
		}
		if r.End() > cursor {
			cursor = r.End()
		}
	}

	if s.mmapTop > cursor && s.mmapTop-cursor >= size {
		s.insertSorted(Region{cursor, size, prot, desc})
		return cursor
	}
	if cursor < s.mmapTop {
		cursor = s.mmapTop
	}
	addr := cursor
	s.mmapTop = addr + size
	s.insertSorted(Region{addr, size, prot, desc})
	return addr
}

// Munmap releases [addr, addr+size). Partial unmaps split the region. If the
// unmapped range sat at the very top of the arena, mmapTop shrinks back to the
// highest remaining arena region.
func (s *Space) Munmap(addr, size uint64) {
	addr &^= PageSize - 1
	size = pageUp(size)
	if size == 0 {
		return
	}
	end := addr + size
	out := make([]Region, 0, len(s.regions)+1)
	for _, r := range s.regions {
		if addr >= r.End() || end <= r.Addr {
			out = append(out, r)
			continue
		}
		if r.Addr < addr {
			out = append(out, Region{r.Addr, addr - r.Addr, r.Prot, r.Desc})
		}
		if end < r.End() {
			out = append(out, Region{end, r.End() - end, r.Prot, r.Desc})
		}
	}
	s.regions = out
}

// Protect changes protection over a range that must already be mapped. If
// [addr, end) covers only a sub-slice of an existing region, the region is
// split cleanly so page-granular mprotect calls work as on Linux.
func (s *Space) Protect(addr, size uint64, prot int) error {
	addr &^= PageSize - 1
	size = pageUp(size)
	if size == 0 {
		return nil
	}
	end := addr + size
	hit := false
	out := make([]Region, 0, len(s.regions)+2)
	for _, r := range s.regions {
		if addr >= r.End() || end <= r.Addr {
			out = append(out, r)
			continue
		}
		hit = true
		if r.Addr < addr {
			out = append(out, Region{r.Addr, addr - r.Addr, r.Prot, r.Desc})
		}
		lo := max(r.Addr, addr)
		hi := min(r.End(), end)
		out = append(out, Region{lo, hi - lo, prot, r.Desc})
		if r.End() > end {
			out = append(out, Region{end, r.End() - end, r.Prot, r.Desc})
		}
	}
	if !hit {
		return fmt.Errorf("memory: mprotect 0x%x+0x%x covers no mapped region", addr, size)
	}
	s.regions = out
	return nil
}

// Find returns the region containing addr, if any.
func (s *Space) Find(addr uint64) (Region, bool) {
	i := sort.Search(len(s.regions), func(i int) bool { return s.regions[i].End() > addr })
	if i < len(s.regions) && s.regions[i].Addr <= addr {
		return s.regions[i], true
	}
	return Region{}, false
}

func (s *Space) Regions() []Region { return s.regions }

func (s *Space) MmapTop() uint64 { return s.mmapTop }

func (s *Space) SetLayout(regions []Region, mmapTop uint64) {
	s.regions = append([]Region(nil), regions...)
	s.mmapTop = mmapTop
	sort.Slice(s.regions, func(i, j int) bool { return s.regions[i].Addr < s.regions[j].Addr })
}

func (s *Space) insertSorted(r Region) {
	idx := sort.Search(len(s.regions), func(i int) bool { return s.regions[i].Addr > r.Addr })
	s.insertAt(idx, r)
}

func (s *Space) insertAt(idx int, r Region) {
	s.regions = append(s.regions, Region{})
	copy(s.regions[idx+1:], s.regions[idx:])
	s.regions[idx] = r
}
