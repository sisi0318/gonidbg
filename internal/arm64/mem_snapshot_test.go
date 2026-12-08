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
