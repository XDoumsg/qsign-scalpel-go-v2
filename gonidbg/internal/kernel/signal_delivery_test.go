package kernel

import (
	"errors"
	"github.com/sisi0318/gonidbg/internal/emu"
	"testing"
)

type deliveryContext struct {
	regs  map[emu.Reg]uint64
	freed bool
}

func (c *deliveryContext) Free() error { c.freed = true; return nil }

type deliveryBackend struct {
	*testBackend
	saved    *deliveryContext
	failSave bool
}

func (b *deliveryBackend) SaveContext() (emu.CPUContext, error) {
	if b.failSave {
		return nil, errors.New("save")
	}
	r := map[emu.Reg]uint64{}
	for k, v := range b.regs {
		r[k] = v
	}
	b.saved = &deliveryContext{regs: r}
	return b.saved, nil
}
func (b *deliveryBackend) RestoreContext(c emu.CPUContext) error {
	b.regs = map[emu.Reg]uint64{}
	for k, v := range c.(*deliveryContext).regs {
		b.regs[k] = v
	}
	return nil
}
func (b *deliveryBackend) ReadGPRegs() ([34]uint64, error) {
	var r [34]uint64
	r[0] = b.regs[emu.RegX0]
	r[31] = b.regs[emu.RegSP]
	r[32] = b.regs[emu.RegPC]
	return r, nil
}
func deliveryFixture(t *testing.T) (*Context, *deliveryBackend) {
	c, b, _ := signalFixture(t)
	d := &deliveryBackend{testBackend: b}
	c.B = d
	if err := c.Mem.Map(0x20000, 0x4000, 3, "stack"); err != nil {
		t.Fatal(err)
	}
	if err := c.Mem.Map(0x30000, 4096, 5, "handler"); err != nil {
		t.Fatal(err)
	}
	d.regs[emu.RegSP] = 0x24000
	d.regs[emu.RegPC] = 0x90004
	d.regs[emu.RegX0] = 42
	c.SetSignalRestorer(0x30100)
	signalPut(t, b, 0x10000, 0x30000)
	signalPut(t, b, 0x10008, 4)
	signalPut(t, b, 0x10018, 1<<11)
	if ret := c.signalMasks.sigaction(c, [6]uint64{10, 0x10000, 0, 8}); ret != 0 {
		t.Fatal(ret)
	}
	if ret := sysTgkill(c, [6]uint64{100, 100, 10}); ret != 0 {
		t.Fatal(ret)
	}
	return c, d
}
func TestSignalDeliveryFrameAndReturn(t *testing.T) {
	c, b := deliveryFixture(t)
	if ret := c.DeliverPendingSignal(); ret != 1 {
		t.Fatal(ret)
	}
	if b.regs[emu.RegPC] != 0x30000 || b.regs[emu.RegX0] != 10 || b.regs[emu.RegX2] != b.regs[emu.RegSP]+128 {
		t.Fatal(b.regs)
	}
	if c.signalMasks.byTID[100] != (1<<9 | 1<<11) {
		t.Fatal(c.signalMasks.byTID)
	}
	if ret := c.DeliverPendingSignal(); ret != 0 {
		t.Fatal(ret)
	}
	if ret := c.ReturnSignal(); ret != 0 {
		t.Fatal(ret)
	}
	if b.regs[emu.RegPC] != 0x90004 || b.regs[emu.RegX0] != 42 || b.regs[emu.RegSP] != 0x24000 || !b.saved.freed || c.signalMasks.byTID[100] != 0 {
		t.Fatal("restore failed")
	}
}
func TestSignalReturnChecksRevokedReadPermission(t *testing.T) {
	c, b := deliveryFixture(t)
	if got := c.DeliverPendingSignal(); got != 1 {
		t.Fatal(got)
	}
	if err := c.Mem.Protect(0x22000, 0x2000, emu.ProtWrite); err != nil {
		t.Fatal(err)
	}
	if got := c.ReturnSignal(); got != -EFAULT {
		t.Fatal(got)
	}
	if b.saved.freed || len(c.signalMasks.active) != 1 || b.regs[emu.RegPC] != 0x30000 {
		t.Fatal("failed return changed context")
	}
	if err := c.Mem.Protect(0x22000, 0x2000, emu.ProtRead|emu.ProtWrite); err != nil {
		t.Fatal(err)
	}
	if got := c.ReturnSignal(); got != 0 {
		t.Fatal(got)
	}
}

func TestSignalDeliveryFailureRetainsPendingAndMask(t *testing.T) {
	c, b := deliveryFixture(t)
	b.failSave = true
	if ret := c.DeliverPendingSignal(); ret != -EFAULT {
		t.Fatal(ret)
	}
	if len(c.signalMasks.pending[100]) != 1 || c.signalMasks.byTID[100] != 0 {
		t.Fatal("failure committed")
	}
	b.failSave = false
	if ret := c.DeliverPendingSignal(); ret != 1 {
		t.Fatal(ret)
	}
	signalPut(t, b.testBackend, b.regs[emu.RegSP]+168, 123)
	if ret := c.ReturnSignal(); ret != -ENOSYS {
		t.Fatal(ret)
	}
	if b.saved.freed {
		t.Fatal("failed return freed active context")
	}
	c.ReleaseSignalFrame(100)
	if !b.saved.freed || len(c.signalMasks.active) != 0 || c.signalMasks.byTID[100] != 0 {
		t.Fatal("cleanup failed")
	}
}
