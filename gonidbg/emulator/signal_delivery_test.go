package emulator

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

type signalTestBackend struct{ *cloneBackend }

func (b *signalTestBackend) ReadGPRegs() ([34]uint64, error) {
	var r [34]uint64
	r[0] = b.regs[emu.RegX0]
	r[31] = b.regs[emu.RegSP]
	r[32] = b.regs[emu.RegPC]
	return r, nil
}
func (*signalTestBackend) FlushCache() error { return nil }

func TestSignalInterruptDeliveryAndSigreturnPreservesResult(t *testing.T) {
	b := &signalTestBackend{&cloneBackend{&childTIDBackend{&futexTestBackend{regs: make(map[emu.Reg]uint64)}, make(map[uint64]byte)}}}
	space := memory.NewSpace()
	_ = space.Map(0x10000, 0x4000, 3, "stack")
	_ = space.Map(0x20000, 4096, 5, "code")
	e := &Emulator{be: b, mem: space, cfg: Config{Pid: 77}, nextStub: 0x20800}
	e.kctx = &kernel.Context{B: b, Mem: space, Pid: 77, CurrentTID: e.currentThreadID}
	var action [32]byte
	binary.LittleEndian.PutUint64(action[:], 0x20000)
	binary.LittleEndian.PutUint64(action[8:], 4)
	_ = b.MemWrite(0x10000, action[:])
	b.regs[emu.RegPC] = 0x20404
	b.regs[emu.RegSP] = 0x14000
	b.regs[emu.RegX8] = 134
	b.regs[emu.RegX0] = 10
	b.regs[emu.RegX1] = 0x10000
	b.regs[emu.RegX3] = 8
	e.onInterrupt(b, 0)
	b.regs[emu.RegX8] = 131
	b.regs[emu.RegX0] = 77
	b.regs[emu.RegX1] = 77
	b.regs[emu.RegX2] = 10
	e.onInterrupt(b, 0)
	if b.regs[emu.RegPC] != 0x20000 || b.regs[emu.RegX0] != 10 || b.regs[emu.RegLR] != 0x20800 {
		t.Fatal(b.regs)
	}
	// Simulate handler RET into the actual mov x8,139;svc trampoline.
	code, _ := b.MemRead(0x20800, 8)
	if binary.LittleEndian.Uint32(code) != 0xd2801168 || binary.LittleEndian.Uint32(code[4:]) != 0xd4000001 {
		t.Fatalf("restorer %x", code)
	}
	b.regs[emu.RegPC] = 0x20808
	b.regs[emu.RegX8] = 139
	b.regs[emu.RegX0] = 999
	e.onInterrupt(b, 0)
	if b.regs[emu.RegPC] != 0x20404 || b.regs[emu.RegX0] != 0 || b.regs[emu.RegSP] != 0x14000 {
		t.Fatalf("sigreturn failed %v", b.regs)
	}
}
