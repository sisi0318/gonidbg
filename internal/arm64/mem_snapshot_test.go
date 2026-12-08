package arm64

import "testing"

// Restoring an older snapshot must not let a later snapshot reuse the number
// of one that is still alive. It did: after A, B, Restore(A), a third snapshot
// got B's number, so Restore(B) took the dirty-page fast path against the
// third snapshot's baseline and left A's contents in place.
func TestRestoreWithSeveralLiveSnapshots(t *testing.T) {
	c := newTest(t)
	set := func(v byte) {
		t.Helper()
		if err := c.Mem.HostWrite(tData, []byte{v}); err != nil {
			t.Fatal(err)
		}
	}
	get := func() byte {
		t.Helper()
		var b [1]byte
		if err := c.Mem.HostRead(tData, b[:]); err != nil {
			t.Fatal(err)
		}
		return b[0]
	}

	set(1)
	a := c.Mem.SnapshotPages()
	set(2)
	b := c.Mem.SnapshotPages()
	c.Mem.RestorePages(a)
	if got := get(); got != 1 {
		t.Fatalf("after Restore(A): %d, want 1", got)
	}
	third := c.Mem.SnapshotPages()
	set(3)
	c.Mem.RestorePages(b)
	if got := get(); got != 2 {
		t.Errorf("after Restore(B): %d, want 2", got)
	}
	c.Mem.RestorePages(third)
	if got := get(); got != 1 {
		t.Errorf("after Restore(third): %d, want 1", got)
	}
	c.Mem.RestorePages(a)
	if got := get(); got != 1 {
		t.Errorf("after Restore(A) again: %d, want 1", got)
	}
}

// A count large enough to wrap the instruction counter means "no limit", not
// "stop immediately".
func TestRunCountDoesNotWrap(t *testing.T) {
	const nop = 0xd503201f
	c := newTest(t, nop, nop, nop, 0xd4200000) // ..., brk
	run(t, c, 1)
	hit := false
	c.AddInterruptHook(func(uint32) { hit = true; c.Stop() })
	if err := c.Run(0, ^uint64(0)); err != nil {
		t.Fatal(err)
	}
	if !hit || c.PC != tCode+12 {
		t.Errorf("Run with a huge count stopped at %#x (brk reached: %v), want it to run to the brk at %#x", c.PC, hit, uint64(tCode+12))
	}
}

func TestDisasmForms(t *testing.T) {
	for insn, want := range map[uint32]string{
		0x0b228020: "add w0, w1, w2, sxtb",
		0x6b22c03f: "cmp w1, w2, sxtw",
		0x4e221c20: "and v0.16b, v1.16b, v2.16b",
		0x4ea11c20: "mov v0.16b, v1.16b",
		0x6e221c20: "eor v0.16b, v1.16b, v2.16b",
	} {
		if got := Disasm(insn, 0); got != want {
			t.Errorf("Disasm(%#08x) = %q, want %q", insn, got, want)
		}
	}
}

// Code hooks are matched per page: a hook must fire for exactly the
// instructions in its range, whether it was there from the start, was added
// while the code was already running, or shares its page with unhooked code.
func TestCodeHookPageFiltering(t *testing.T) {
	const (
		nop   = 0xd503201f
		svc   = 0xd4000001
		brk   = 0xd4200000
		other = tCode + 0x40000 // a second code page
	)
	bOther := 0x14000000 | uint32((other-(tCode+8))/4) // b other, from the third word
	c := newTest(t, nop, nop, bOther)
	if err := c.Mem.Map(other, PageSize, ProtRead|ProtExec); err != nil {
		t.Fatal(err)
	}
	code := []uint32{nop, nop, svc, nop, nop, brk}
	buf := make([]byte, 4*len(code))
	for i, w := range code {
		buf[4*i] = byte(w)
		buf[4*i+1] = byte(w >> 8)
		buf[4*i+2] = byte(w >> 16)
		buf[4*i+3] = byte(w >> 24)
	}
	if err := c.Mem.HostWrite(other, buf); err != nil {
		t.Fatal(err)
	}

	var hits []uint64
	record := func(addr uint64, _ uint32) { hits = append(hits, addr) }
	// From the start: the second instruction of the other page only.
	c.AddCodeHook(other+4, other+4, record)
	var late func()
	c.AddInterruptHook(func(intno uint32) {
		switch intno {
		case ExcpSWI:
			// Added mid-run, on the page that is executing right now (first
			// pass only).
			if late == nil {
				late = c.AddCodeHook(other+16, other+16, record)
			}
		default:
			c.Stop()
		}
	})
	if err := c.Run(0, 0); err != nil {
		t.Fatal(err)
	}
	want := []uint64{other + 4, other + 16}
	if len(hits) != len(want) || hits[0] != want[0] || hits[1] != want[1] {
		t.Fatalf("hooks fired at %#x, want %#x", hits, want)
	}

	// Removed hooks stop firing; the remaining one still does.
	late()
	hits = nil
	c.PC = tCode
	if err := c.Run(0, 0); err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0] != other+4 {
		t.Errorf("after removing the late hook, hooks fired at %#x, want [%#x]", hits, uint64(other+4))
	}
}
