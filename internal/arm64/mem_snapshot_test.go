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
