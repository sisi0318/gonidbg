package kernel

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sisi0318/gonidbg/internal/memory"
)

// Regression tests for defects found in the December 2026 audit.

const (
	tPathAddr = 0x1000_0000 // scratch for path strings
	tBufAddr  = 0x2000_0000 // scratch for I/O buffers
	tIovAddr  = 0x3000_0000 // scratch for iovec arrays
)

// openOverlay opens (creating if needed) a writable in-memory file.
func openOverlay(t *testing.T, c *Context, path string, flags uint64) uint64 {
	t.Helper()
	if err := c.B.MemWrite(tPathAddr, append([]byte(path), 0)); err != nil {
		t.Fatal(err)
	}
	dirfd := int64(atFDCWD)
	fd := sysOpenat(c, [6]uint64{uint64(dirfd), tPathAddr, flags, 0o644})
	if fd < 0 {
		t.Fatalf("openat(%q, %#x) = %d", path, flags, fd)
	}
	return uint64(fd)
}

func fileBytes(t *testing.T, c *Context, fd uint64) []byte {
	t.Helper()
	f := c.fdTable()[int32(fd)]
	if f == nil {
		t.Fatalf("fd %d is not open", fd)
	}
	return c.fileData(f)
}

// writev must write a large iovec completely before moving on. It used to cut
// every iovec to its first 1 MiB and continue with the next one, returning a
// short count for data that was already out of order in the file.
func TestWritevLargeIovec(t *testing.T) {
	be := newMemBE()
	c := newCtx(be)
	fd := openOverlay(t, c, "/data/local/tmp/big", oCREAT|oRDWR)

	const big = 2<<20 + 123
	want := bytes.Repeat([]byte{'A'}, big)
	want = append(want, "TAIL"...)
	if err := be.MemWrite(tBufAddr, want); err != nil {
		t.Fatal(err)
	}
	iov := make([]byte, 32)
	binary.LittleEndian.PutUint64(iov[0:], tBufAddr)
	binary.LittleEndian.PutUint64(iov[8:], big)
	binary.LittleEndian.PutUint64(iov[16:], tBufAddr+big)
	binary.LittleEndian.PutUint64(iov[24:], 4)
	if err := be.MemWrite(tIovAddr, iov); err != nil {
		t.Fatal(err)
	}

	if n := sysWritev(c, [6]uint64{fd, tIovAddr, 2}); n != int64(len(want)) {
		t.Errorf("writev = %d, want %d", n, len(want))
	}
	if got := fileBytes(t, c, fd); !bytes.Equal(got, want) {
		t.Errorf("file holds %d bytes ending %q, want %d bytes ending \"TAIL\"",
			len(got), got[max(0, len(got)-8):], len(want))
	}
	if n := sysWritev(c, [6]uint64{fd, tIovAddr, 1025}); n != -EINVAL {
		t.Errorf("writev with 1025 iovecs = %d, want -EINVAL", n)
	}
}

// Sizes and offsets from guest registers must not become host allocations of
// the same magnitude: a failed allocation is a fatal runtime error.
func TestGuestSizesAreBounded(t *testing.T) {
	be := newMemBE()
	c := newCtx(be)
	c.Mem = memory.NewSpace()
	fd := openOverlay(t, c, "/data/local/tmp/sparse", oCREAT|oRDWR)
	if err := be.MemWrite(tBufAddr, []byte("x")); err != nil {
		t.Fatal(err)
	}

	// write() one byte far past EOF: used to allocate offset+1 bytes.
	if r := sysLseek(c, [6]uint64{fd, 1 << 40, 0}); r != 1<<40 {
		t.Fatalf("lseek = %d", r)
	}
	if r := sysWrite(c, [6]uint64{fd, tBufAddr, 1}); r != -EFBIG {
		t.Errorf("write at offset 1<<40 = %d, want -EFBIG", r)
	}
	// pwrite64 at the largest offset: offset+len wrapped negative and panicked.
	if r := sysPwrite64(c, [6]uint64{fd, tBufAddr, 1, 1<<63 - 1}); r != -EFBIG {
		t.Errorf("pwrite64 at INT64_MAX = %d, want -EFBIG", r)
	}
	if n := len(fileBytes(t, c, fd)); n != 0 {
		t.Errorf("rejected writes left %d bytes in the file", n)
	}
	if r := sysFtruncate(c, [6]uint64{fd, maxOverlayFile + 1}); r != -EFBIG {
		t.Errorf("ftruncate past the limit = %d, want -EFBIG", r)
	}
	// Writes inside the limit still work, sparse or not.
	if r := sysPwrite64(c, [6]uint64{fd, tBufAddr, 1, 4096}); r != 1 {
		t.Errorf("pwrite64 at 4096 = %d, want 1", r)
	}
	if n := len(fileBytes(t, c, fd)); n != 4097 {
		t.Errorf("file is %d bytes, want 4097", n)
	}

	const anon = 0x22 // MAP_PRIVATE|MAP_ANONYMOUS
	noFd := ^uint64(0)
	for _, length := range []uint64{maxMapLen + 1, 1 << 47, ^uint64(0) - 100} {
		if r := sysMmap(c, [6]uint64{0, length, 3, anon, noFd, 0}); r != -ENOMEM {
			t.Errorf("mmap(len=%#x) = %d, want -ENOMEM", length, r)
		}
	}
	if n := len(c.Mem.Regions()); n != 0 {
		t.Errorf("rejected mmaps left %d regions in the allocator", n)
	}
	// A file mapping longer than the file takes what the file has past offset.
	if r := sysMmap(c, [6]uint64{0, maxMapLen, 1, 0x2, fd, 8}); r < 0 {
		t.Errorf("file mmap with a long length = %d", r)
	}
	if r := sysMremap(c, [6]uint64{0x40000000, 0x1000, 1 << 47, 1}); r != -ENOMEM {
		t.Errorf("mremap to 1<<47 = %d, want -ENOMEM", r)
	}
	if r := sysBrk(c, [6]uint64{brkLimit + 0x1000}); r != BrkBase {
		t.Errorf("brk past the arena = %#x, want it refused at %#x", r, uint64(BrkBase))
	}
}
