package memory

import "testing"

func TestMmapMonotonicAndFind(t *testing.T) {
	s := NewSpace()
	a := s.Mmap(0x100, ProtRW, "a")
	b := s.Mmap(0x1, ProtRW, "b") // rounds up to one page
	if a != MmapBase {
		t.Fatalf("first mmap = 0x%x, want 0x%x", a, MmapBase)
	}
	if b != MmapBase+0x1000 {
		t.Fatalf("second mmap = 0x%x, want 0x%x", b, MmapBase+0x1000)
	}
	if r, ok := s.Find(a + 0x10); !ok || r.Desc != "a" {
		t.Fatalf("Find(a+0x10) = %+v ok=%v", r, ok)
	}
}

func TestMunmapSplit(t *testing.T) {
	s := NewSpace()
	base := s.Mmap(0x4000, ProtRW, "big") // 4 pages
	s.Munmap(base+0x1000, 0x1000)         // punch a hole in page 2
	if _, ok := s.Find(base + 0x1000); ok {
		t.Fatal("hole should be unmapped")
	}
	if _, ok := s.Find(base); !ok {
		t.Fatal("head should remain")
	}
	if _, ok := s.Find(base + 0x3000); !ok {
		t.Fatal("tail should remain")
	}
}

func TestMapOverlapRejected(t *testing.T) {
	s := NewSpace()
	if err := s.Map(0x100000, 0x2000, ProtRX, "lib"); err != nil {
		t.Fatal(err)
	}
	if err := s.Map(0x101000, 0x1000, ProtRX, "dup"); err == nil {
		t.Fatal("expected overlap error")
	}
}

const (
	ProtRW = 1 | 2
	ProtRX = 1 | 4
)

func TestMmapReusesFreedHoleAndPartialProtect(t *testing.T) {
	s := NewSpace()
	a := s.Mmap(0x1000, ProtRW, "a")
	b := s.Mmap(0x2000, ProtRW, "b")
	c := s.Mmap(0x1000, ProtRW, "c")
	topBefore := s.MmapTop()

	// Unmapping b punches a 2-page hole [b, c); a 1-page and another 1-page
	// allocation must reuse that hole without growing mmapTop.
	s.Munmap(b, 0x2000)
	d1 := s.Mmap(0x1000, ProtRW, "d1")
	d2 := s.Mmap(0x1000, ProtRW, "d2")
	if d1 != b || d2 != b+0x1000 {
		t.Fatalf("hole reuse got (0x%x, 0x%x), want (0x%x, 0x%x)", d1, d2, b, b+0x1000)
	}
	if s.MmapTop() != topBefore {
		t.Fatalf("mmapTop grew from 0x%x to 0x%x despite hole reuse", topBefore, s.MmapTop())
	}
	_ = a
	_ = c

	// Sub-region Protect must split the region cleanly rather than failing.
	big := s.Mmap(0x3000, ProtRW, "big")
	if err := s.Protect(big+0x1000, 0x1000, ProtRX); err != nil {
		t.Fatalf("partial Protect failed: %v", err)
	}
	rHead, _ := s.Find(big)
	rMid, _ := s.Find(big + 0x1000)
	rTail, _ := s.Find(big + 0x2000)
	if rHead.Prot != ProtRW || rMid.Prot != ProtRX || rTail.Prot != ProtRW {
		t.Fatalf("split protections = (%d, %d, %d), want (%d, %d, %d)",
			rHead.Prot, rMid.Prot, rTail.Prot, ProtRW, ProtRX, ProtRW)
	}
}

// Mmap must steer around reserved ranges, both when the arena reaches one and
// when a request is too large for the gap in front of it.
func TestMmapAvoidsReservedRanges(t *testing.T) {
	s := NewSpace()
	const resAt, resSize = MmapBase + 0x3000, 0x2000
	s.Reserve(resAt, resSize, "stubs")
	overlaps := func(addr, size uint64) bool { return addr < resAt+resSize && resAt < addr+size }

	if a := s.Mmap(0x2000, ProtRW, "a"); a != MmapBase {
		t.Fatalf("first mmap = %#x, want %#x", a, uint64(MmapBase))
	}
	// One page is left before the reservation; two pages do not fit there.
	b := s.Mmap(0x2000, ProtRW, "b")
	if overlaps(b, 0x2000) || b != resAt+resSize {
		t.Errorf("2-page mmap = %#x, want it right after the reservation at %#x", b, uint64(resAt+resSize))
	}
	// A single page still fits in the gap before it.
	if c := s.Mmap(0x1000, ProtRW, "c"); c != MmapBase+0x2000 {
		t.Errorf("1-page mmap = %#x, want the gap at %#x", c, uint64(MmapBase+0x2000))
	}
	for i := 0; i < 16; i++ {
		if a := s.Mmap(0x1000, ProtRW, "fill"); overlaps(a, 0x1000) {
			t.Fatalf("mmap %d landed inside the reservation: %#x", i, a)
		}
	}
	for _, r := range s.Regions() {
		if r.Desc == "stubs" {
			t.Error("a reservation is listed as a region")
		}
	}
	if err := s.Map(MmapBase+0x100000, ^uint64(0)-0x10000, ProtRW, "wrap"); err == nil {
		t.Error("Map accepted a range that wraps the address space")
	}
}
