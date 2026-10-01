package kernel

import "testing"

type countedSignalContext struct{ frees int }

func (c *countedSignalContext) Free() error { c.frees++; return nil }
func TestSignalReleaseAllSuspendedFrames(t *testing.T) {
	a, b := &countedSignalContext{}, &countedSignalContext{}
	c := &Context{}
	c.signalMasks.active = map[int64]signalFrame{100: {cpu: a, mask: 1}, 101: {cpu: b, mask: 2}}
	c.signalMasks.byTID = map[int64]uint64{100: 7, 101: 7}
	c.ReleaseSignalFrames()
	c.ReleaseSignalFrames()
	if a.frees != 1 || b.frees != 1 || len(c.signalMasks.active) != 0 {
		t.Fatal("saved contexts leaked or freed twice")
	}
	if c.signalMasks.byTID[100] != 1 || c.signalMasks.byTID[101] != 2 {
		t.Fatal("masks not restored")
	}
}
