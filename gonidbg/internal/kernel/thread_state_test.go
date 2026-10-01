package kernel

import "testing"

func TestThreadStateInheritanceAndCleanup(t *testing.T) {
	c := &Context{}
	c.signalMasks.byTID = map[int64]uint64{10: 0x24}
	c.prctl.names = map[int64][16]byte{10: {'p', 'a', 'r', 'e', 'n', 't'}}
	c.InheritThreadState(10, 11)
	c.signalMasks.byTID[10] = 0x40
	c.prctl.names[10] = [16]byte{'n', 'e', 'w'}
	if c.signalMasks.byTID[11] != 0x24 || c.prctl.names[11][0] != 'p' {
		t.Fatal("child did not snapshot parent state")
	}
	c.InheritThreadState(11, 12)
	c.ForgetThreadState(11)
	if _, ok := c.signalMasks.byTID[11]; ok {
		t.Fatal("mask leaked")
	}
	if _, ok := c.prctl.names[11]; ok {
		t.Fatal("name leaked")
	}
	if c.signalMasks.byTID[12] != 0x24 || c.prctl.names[12][0] != 'p' {
		t.Fatal("cleanup affected descendant")
	}
	c.InheritThreadState(99, 11)
	if c.signalMasks.byTID[11] != 0 || c.prctl.names[11] != ([16]byte{}) {
		t.Fatal("reused tid retained stale state")
	}
}
