package kernel

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"sort"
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

// fsHarness drives the file syscalls against the mock backend.
type fsHarness struct {
	t  *testing.T
	c  *Context
	be *memBE
}

func newFS(t *testing.T) *fsHarness {
	be := newMemBE()
	return &fsHarness{t: t, c: newCtx(be), be: be}
}

// path stores s as a C string at one of two scratch slots and returns its address.
func (h *fsHarness) path(slot int, s string) uint64 {
	addr := uint64(tPathAddr + slot*0x1000)
	if err := h.be.MemWrite(addr, append([]byte(s), 0)); err != nil {
		h.t.Fatal(err)
	}
	return addr
}

func (h *fsHarness) open(p string, flags uint64) int64 {
	return sysOpenat(h.c, [6]uint64{^uint64(99), h.path(0, p), flags, 0o644}) // -100 = AT_FDCWD
}

func (h *fsHarness) mustOpen(p string, flags uint64) uint64 {
	h.t.Helper()
	fd := h.open(p, flags)
	if fd < 0 {
		h.t.Fatalf("open(%q, %#x) = %d", p, flags, fd)
	}
	return uint64(fd)
}

func (h *fsHarness) write(fd uint64, s string) int64 {
	if err := h.be.MemWrite(tBufAddr, []byte(s)); err != nil {
		h.t.Fatal(err)
	}
	return sysWrite(h.c, [6]uint64{fd, tBufAddr, uint64(len(s))})
}

func (h *fsHarness) read(fd uint64, n int) string {
	h.t.Helper()
	r := sysRead(h.c, [6]uint64{fd, tBufAddr + 0x10000, uint64(n)})
	if r < 0 {
		h.t.Fatalf("read(fd %d) = %d", fd, r)
	}
	b, _ := h.be.MemRead(tBufAddr+0x10000, uint64(r))
	return string(b)
}

func (h *fsHarness) exists(p string) bool {
	return sysFaccessat(h.c, [6]uint64{^uint64(99), h.path(0, p), 0}) == 0
}

func (h *fsHarness) rename(from, to string) int64 {
	return sysRenameat(h.c, [6]uint64{^uint64(99), h.path(0, from), ^uint64(99), h.path(1, to)})
}

func (h *fsHarness) unlink(p string) int64 {
	return sysUnlinkat(h.c, [6]uint64{^uint64(99), h.path(0, p), 0})
}

// dup() shares the file offset with the original descriptor; it used to copy
// the open-file state, so each descriptor read the file from the start.
func TestDupSharesOffset(t *testing.T) {
	h := newFS(t)
	fd := h.mustOpen("/data/f", oCREAT|oRDWR)
	h.write(fd, "0123456789")
	sysLseek(h.c, [6]uint64{fd, 0, 0})

	dup := uint64(sysDup(h.c, [6]uint64{fd}))
	if a, b := h.read(fd, 4), h.read(dup, 4); a != "0123" || b != "4567" {
		t.Errorf("read via fd then via dup = %q, %q; want \"0123\", \"4567\"", a, b)
	}
	dup3 := uint64(sysDup3(h.c, [6]uint64{fd, 77, 0}))
	if got := h.read(dup3, 4); got != "89" {
		t.Errorf("read via dup3 = %q, want \"89\"", got)
	}
	// A snapshot keeps the descriptors sharing.
	st := h.c.Snapshot()
	h.c.Restore(st)
	sysLseek(h.c, [6]uint64{fd, 2, 0})
	if got := h.read(dup, 3); got != "234" {
		t.Errorf("after Restore, read via dup following lseek on fd = %q, want \"234\"", got)
	}
	// Closing one leaves the other usable.
	sysClose(h.c, [6]uint64{fd})
	if got := h.read(dup, 2); got != "56" {
		t.Errorf("read via dup after closing the original = %q, want \"56\"", got)
	}
}

// An unlinked file stays readable and writable through descriptors that were
// open on it, and writing through them must not bring the name back.
func TestUnlinkWhileOpen(t *testing.T) {
	h := newFS(t)
	fd := h.mustOpen("/data/tmpfile", oCREAT|oRDWR)
	h.write(fd, "hello world")
	if r := h.unlink("/data/tmpfile"); r != 0 {
		t.Fatalf("unlink = %d", r)
	}
	if h.exists("/data/tmpfile") {
		t.Error("the path still exists after unlink")
	}
	sysLseek(h.c, [6]uint64{fd, 0, 0})
	if got := h.read(fd, 64); got != "hello world" {
		t.Errorf("read after unlink = %q, want the file's contents", got)
	}
	h.write(fd, "!")
	if h.exists("/data/tmpfile") {
		t.Error("writing through the descriptor recreated the unlinked path")
	}
	// A new file of the same name is a different file.
	fd2 := h.mustOpen("/data/tmpfile", oCREAT|oRDWR)
	h.write(fd2, "new")
	sysLseek(h.c, [6]uint64{fd, 0, 0})
	if got := h.read(fd, 64); got != "hello world!" {
		t.Errorf("old descriptor reads %q after the name was reused", got)
	}
	sysClose(h.c, [6]uint64{fd})
	for k := range h.c.wfiles {
		if k != "/data/tmpfile" {
			t.Errorf("overlay still holds %q after the last descriptor closed", k)
		}
	}
}

func TestRenameSemantics(t *testing.T) {
	h := newFS(t)
	fd := h.mustOpen("/data/a.tmp", oCREAT|oRDWR)
	h.write(fd, "payload")

	// Onto itself: nothing happens. It used to delete the file.
	if r := h.rename("/data/a.tmp", "/data/a.tmp"); r != 0 || !h.exists("/data/a.tmp") {
		t.Errorf("rename onto itself = %d, file exists = %v", r, h.exists("/data/a.tmp"))
	}
	if r := h.rename("/data/missing", "/data/missing"); r != -ENOENT {
		t.Errorf("rename of a missing file onto itself = %d, want -ENOENT", r)
	}

	// The open descriptor follows the file; a later write must not recreate
	// the old name.
	if r := h.rename("/data/a.tmp", "/data/a.final"); r != 0 {
		t.Fatalf("rename = %d", r)
	}
	h.write(fd, "+more")
	if h.exists("/data/a.tmp") {
		t.Error("a write through the descriptor recreated the old name")
	}
	final := h.mustOpen("/data/a.final", oRDWR)
	if got := h.read(final, 64); got != "payload+more" {
		t.Errorf("renamed file holds %q, want \"payload+more\"", got)
	}

	// A directory created with mkdirat moves with its contents.
	sysMkdirat(h.c, [6]uint64{^uint64(99), h.path(0, "/data/dir1"), 0o755})
	inner := h.mustOpen("/data/dir1/x", oCREAT|oRDWR)
	h.write(inner, "x")
	if r := h.rename("/data/dir1", "/data/dir2"); r != 0 {
		t.Fatalf("rename of a directory = %d", r)
	}
	if !h.exists("/data/dir2/x") || h.exists("/data/dir1/x") {
		t.Errorf("after the directory rename: dir2/x exists = %v, dir1/x exists = %v",
			h.exists("/data/dir2/x"), h.exists("/data/dir1/x"))
	}
}

func TestOpenFlags(t *testing.T) {
	h := newFS(t)
	fd := h.mustOpen("/data/lock", oCREAT|oEXCL|oRDWR)
	h.write(fd, "x")
	if r := h.open("/data/lock", oCREAT|oEXCL|oRDWR); r != -EEXIST {
		t.Errorf("O_CREAT|O_EXCL on an existing file = %d, want -EEXIST", r)
	}
	if r := h.open("/data/lock", oCREAT|oRDWR); r < 0 {
		t.Errorf("O_CREAT without O_EXCL on an existing file = %d", r)
	}
	// 0x10000 is O_DIRECT on arm64, not O_DIRECTORY.
	if r := h.open("/data/lock", 0x10000); r < 0 {
		t.Errorf("open(file, O_DIRECT) = %d", r)
	}
	if r := h.open("/data/lock", oDIRECTORY); r != -ENOTDIR {
		t.Errorf("open(file, O_DIRECTORY) = %d, want -ENOTDIR", r)
	}
	// An empty path names nothing, whatever the overlay holds.
	if r := h.open("", 0); r != -ENOENT {
		t.Errorf("open(\"\") = %d, want -ENOENT", r)
	}
}

// A directory listing must come out in the same order every time.
func TestDirEntriesAreOrdered(t *testing.T) {
	h := newFS(t)
	names := []string{"q", "b", "x", "a", "m", "c", "z", "k"}
	for _, n := range names {
		h.mustOpen("/data/dir/"+n, oCREAT|oRDWR)
	}
	sysMkdirat(h.c, [6]uint64{^uint64(99), h.path(0, "/data/dir/sub"), 0o755})
	var first []string
	for round := 0; round < 20; round++ {
		var got []string
		for _, e := range h.c.dirEntries("/data/dir") {
			got = append(got, e.Name)
		}
		if round == 0 {
			first = got
			if len(got) != len(names)+3 || got[0] != "." || got[1] != ".." {
				t.Fatalf("listing = %v", got)
			}
			if !sort.StringsAreSorted(got[2:]) {
				t.Errorf("listing is not sorted: %v", got)
			}
			continue
		}
		if !reflect.DeepEqual(got, first) {
			t.Fatalf("listing changed between calls:\n %v\n %v", first, got)
		}
	}
}
