package emulator

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

type cloneContext struct{ regs map[emu.Reg]uint64 }

func (*cloneContext) Free() error { return nil }

type cloneBackend struct{ *childTIDBackend }

func (*cloneBackend) MemMap(uint64, uint64, int) error { return nil }
func (b *cloneBackend) SaveContext() (emu.CPUContext, error) {
	r := make(map[emu.Reg]uint64)
	for k, v := range b.regs {
		r[k] = v
	}
	return &cloneContext{r}, nil
}
func (b *cloneBackend) RestoreContext(c emu.CPUContext) error {
	b.regs = make(map[emu.Reg]uint64)
	for k, v := range c.(*cloneContext).regs {
		b.regs[k] = v
	}
	return nil
}
func TestRawCloneResumesChildContextAndClearsTID(t *testing.T) {
	b := &cloneBackend{&childTIDBackend{&futexTestBackend{regs: make(map[emu.Reg]uint64)}, make(map[uint64]byte)}}
	space := memory.NewSpace()
	_ = space.Map(0x1000, 0x4000, 3, "test")
	e := &Emulator{be: b, mem: space, cfg: Config{Pid: 77}}
	e.kctx = &kernel.Context{B: b, Mem: space, Pid: 77, CurrentTID: e.currentThreadID}
	flags := uint64(0x10900 | 0x80000 | 0x100000 | 0x200000 | 0x1000000)
	b.regs[emu.RegX0] = flags
	b.regs[emu.RegX1] = 0x5000
	b.regs[emu.RegX2] = 0x1000
	b.regs[emu.RegX3] = 0x3000
	b.regs[emu.RegX4] = 0x1004
	b.regs[emu.RegPC] = 0x8080
	b.regs[emu.RegTPIDR_EL0] = 0x2000
	e.handleClone(b)
	if b.regs[emu.RegX0] != 78 || b.regs[emu.RegTPIDR_EL0] != 0x2000 || len(e.fibers) != 1 {
		t.Fatal("parent clone state")
	}
	f := e.fibers[0]
	for _, addr := range []uint64{0x1000, 0x1004} {
		d, _ := b.MemRead(addr, 4)
		if binary.LittleEndian.Uint32(d) != 78 {
			t.Fatal("TID publication")
		}
	}
	b.start = func() {
		if b.regs[emu.RegX0] != 0 || b.regs[emu.RegSP] != 0x5000 || b.regs[emu.RegTPIDR_EL0] != 0x3000 || b.regs[emu.RegPC] != 0x8080 {
			t.Fatalf("child registers: %v", b.regs)
		}
		e.handleSchedSyscall(b, sysNRexit)
	}
	if _, err := e.RunThreads(); err != nil {
		t.Fatal(err)
	}
	d, _ := b.MemRead(0x1004, 4)
	if binary.LittleEndian.Uint32(d) != 0 || !f.reaped || b.regs[emu.RegTPIDR_EL0] != 0x2000 {
		t.Fatal("clone cleanup/TLS restoration")
	}
}
