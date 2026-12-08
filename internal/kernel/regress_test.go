package kernel

import (
	"bytes"
	"encoding/binary"
	"testing"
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
