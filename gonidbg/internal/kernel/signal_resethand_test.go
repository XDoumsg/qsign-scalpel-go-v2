package kernel

import (
	"encoding/binary"
	"testing"
)

func TestSignalResethandCommitsOnlyOnDelivery(t *testing.T) {
	c, b := deliveryFixture(t)
	a := c.signalMasks.actions[10]
	binary.LittleEndian.PutUint64(a.raw[8:], 4|saResethand)
	c.signalMasks.actions[10] = a
	b.failSave = true
	if got := c.DeliverPendingSignal(); got != -EFAULT {
		t.Fatal(got)
	}
	action := c.signalMasks.actions[10]
	if binary.LittleEndian.Uint64(action.raw[:]) != 0x30000 {
		t.Fatal("failed delivery reset disposition")
	}
	b.failSave = false
	if got := c.DeliverPendingSignal(); got != 1 {
		t.Fatal(got)
	}
	action = c.signalMasks.actions[10]
	if binary.LittleEndian.Uint64(action.raw[:]) != 0 {
		t.Fatal("handler not reset before execution")
	}
	if binary.LittleEndian.Uint64(action.raw[8:]) != 4|saResethand {
		t.Fatal("flags lost")
	}
	if got := c.ReturnSignal(); got != 0 {
		t.Fatal(got)
	}
	action = c.signalMasks.actions[10]
	if binary.LittleEndian.Uint64(action.raw[:]) != 0 {
		t.Fatal("sigreturn restored one-shot handler")
	}
}
