package kernel

import "testing"

// Opening for writing without O_CREAT must not create the file. It used to, so
// a probe like open("/system/xbin/tool", O_RDWR) succeeded and every later
// access() found the file.
func TestOpenDoesNotCreate(t *testing.T) {
	h := newFS(t)
	for _, flags := range []uint64{oWRONLY, oRDWR, oRDWR | oTRUNC, oWRONLY | oAPPEND} {
		if r := h.open("/data/nope", flags); r != -ENOENT {
			t.Errorf("open(missing, %#x) = %d, want -ENOENT", flags, r)
		}
	}
	if h.exists("/data/nope") {
		t.Error("the failed open created the file")
	}
}

// Every open of /dev/ashmem is a region of its own, gone when it is closed.
func TestAshmem(t *testing.T) {
	h := newFS(t)
	a, b := h.mustOpen("/dev/ashmem", oRDWR), h.mustOpen("/dev/ashmem", oRDWR)
	h.write(a, "secret")
	if got := h.read(b, 16); got != "" {
		t.Errorf("a second region reads %q", got)
	}
	sysClose(h.c, [6]uint64{a})
	sysClose(h.c, [6]uint64{b})
	if n := len(h.c.wfiles); n != 0 {
		t.Errorf("%d regions left after closing them", n)
	}
}

func TestUnlinkAndMkdirErrors(t *testing.T) {
	h := newFS(t)
	const atRemovedir = 0x200
	rmdir := func(p string) int64 { return sysUnlinkat(h.c, [6]uint64{^uint64(99), h.path(0, p), atRemovedir}) }
	mkdir := func(p string) int64 { return sysMkdirat(h.c, [6]uint64{^uint64(99), h.path(0, p), 0o755}) }
	want := func(what string, got, want int64) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %d, want %d", what, got, want)
		}
	}
	want("mkdir", mkdir("/data/d"), 0)
	want("second mkdir", mkdir("/data/d"), -EEXIST)
	h.mustOpen("/data/d/f", oCREAT|oRDWR)
	want("mkdir over a file", mkdir("/data/d/f"), -EEXIST)
	want("unlink(directory)", h.unlink("/data/d"), -EISDIR)
	want("rmdir(file)", rmdir("/data/d/f"), -ENOTDIR)
	want("rmdir(not empty)", rmdir("/data/d"), -ENOTEMPTY)
	want("unlink", h.unlink("/data/d/f"), 0)
	want("second unlink", h.unlink("/data/d/f"), -ENOENT)
	want("rmdir", rmdir("/data/d"), 0)
	want("second rmdir", rmdir("/data/d"), -ENOENT)
}

// F_SETFL changes status flags; it used to overwrite the access mode as well.
func TestSetflKeepsAccessMode(t *testing.T) {
	h := newFS(t)
	fd := h.mustOpen("/data/f", oCREAT|oRDWR|oAPPEND)
	const nonblock = 0x800
	sysFcntl(h.c, [6]uint64{fd, 4, nonblock})
	if fl := sysFcntl(h.c, [6]uint64{fd, 3}); fl&3 != oRDWR || fl&nonblock == 0 || fl&oAPPEND != 0 {
		t.Errorf("flags after F_SETFL(O_NONBLOCK) = %#x", fl)
	}
}

// Growing a file in place must not bring back data ftruncate cut off.
func TestGrowAfterTruncateReadsZeros(t *testing.T) {
	h := newFS(t)
	fd := h.mustOpen("/data/f", oCREAT|oRDWR)
	h.write(fd, "0123456789")
	h.write(fd, "x") // leaves spare capacity
	sysFtruncate(h.c, [6]uint64{fd, 2})
	_ = h.be.MemWrite(tBufAddr, []byte("Z"))
	if r := sysPwrite64(h.c, [6]uint64{fd, tBufAddr, 1, 6}); r != 1 {
		t.Fatalf("pwrite64 = %d", r)
	}
	sysLseek(h.c, [6]uint64{fd, 0, 0})
	if got := h.read(fd, 16); got != "01\x00\x00\x00\x00Z" {
		t.Errorf("file = %q", got)
	}
}

// Appending in small pieces reallocated and copied the whole file every time.
func TestSmallAppendsAreLinear(t *testing.T) {
	c := &Context{}
	f := &openFile{path: "/f", writable: true}
	piece := make([]byte, 64)
	grown, last := 0, -1
	for i := 0; i < 16384; i++ {
		c.writeOverlay(f, f.pos, piece, true)
		if n := cap(c.wfiles["/f"]); n != last {
			grown, last = grown+1, n
		}
	}
	if n := len(c.wfiles["/f"]); n != 1<<20 {
		t.Fatalf("file is %d bytes", n)
	}
	if grown > 40 {
		t.Errorf("1 MiB in 64-byte writes reallocated the file %d times", grown)
	}
}
