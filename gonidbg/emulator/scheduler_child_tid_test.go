package emulator

import (
	"encoding/binary"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"github.com/sisi0318/gonidbg/internal/memory"
)

type childTIDBackend struct {
	*futexTestBackend
	mem map[uint64]byte
}

func (b *childTIDBackend) MemRead(addr, size uint64) ([]byte, error) {
	data := make([]byte, size)
	for i := range data {
		data[i] = b.mem[addr+uint64(i)]
	}
	return data, nil
}

func (b *childTIDBackend) MemWrite(addr uint64, data []byte) error {
	for i, v := range data {
		b.mem[addr+uint64(i)] = v
	}
	return nil
}

func TestWorkerSetTidAddressClearsAndWakesOneWaiter(t *testing.T) {
	const childTID = 0x4000
	base := &futexTestBackend{regs: make(map[emu.Reg]uint64)}
	b := &childTIDBackend{futexTestBackend: base, mem: make(map[uint64]byte)}
	initial := make([]byte, 4)
	binary.LittleEndian.PutUint32(initial, 11)
	if err := b.MemWrite(childTID, initial); err != nil {
		t.Fatal(err)
	}
	worker := &fiber{id: 1, tid: 11, state: fsRunnable}
	waiter1 := &fiber{id: 2, tid: 12, state: fsWaiting, waitAddr: childTID, waitBitset: futexBitsetMatchAny}
	waiter2 := &fiber{id: 3, tid: 13, state: fsWaiting, waitAddr: childTID, waitBitset: futexBitsetMatchAny}
	space := memory.NewSpace()
	if err := space.Map(childTID, 4096, emu.ProtRead|emu.ProtWrite, "test"); err != nil {
		t.Fatal(err)
	}
	e := &Emulator{be: b, fibers: []*fiber{worker, waiter1, waiter2}, kctx: &kernel.Context{B: b, Mem: space}}
	e.curFiber = worker
	b.regs[emu.RegX0], b.regs[emu.RegX8] = childTID, sysNRsetTidAddress
	if !e.handleSchedSyscall(b, sysNRsetTidAddress) || b.regs[emu.RegX0] != uint64(worker.tid) || worker.clearChildTID != childTID {
		t.Fatal("set_tid_address did not register worker word")
	}
	e.curFiber = nil
	e.finishFiber(worker)
	word, _ := b.MemRead(childTID, 4)
	if binary.LittleEndian.Uint32(word) != 0 || worker.clearChildTID != 0 {
		t.Fatal("child TID word was not cleared and unregistered")
	}
	if waiter1.state != fsRunnable || waiter2.state != fsWaiting {
		t.Fatalf("waiters=%d,%d", waiter1.state, waiter2.state)
	}
}

func TestWorkerSetTidAddressRejectsInvalidClearWithoutWake(t *testing.T) {
	for _, addr := range []uint64{0, 0x5000, ^uint64(0) - 1} {
		t.Run("invalid", func(t *testing.T) {
			base := &futexTestBackend{regs: make(map[emu.Reg]uint64)}
			b := &childTIDBackend{futexTestBackend: base, mem: make(map[uint64]byte)}
			worker := &fiber{id: 1, tid: 11, state: fsRunnable, clearChildTID: addr}
			waiter := &fiber{id: 2, tid: 12, state: fsWaiting, waitAddr: addr, waitBitset: futexBitsetMatchAny}
			e := &Emulator{be: b, fibers: []*fiber{worker, waiter}, kctx: &kernel.Context{B: b, Mem: memory.NewSpace()}}
			e.finishFiber(worker)
			if worker.clearChildTID != 0 || waiter.state != fsWaiting || len(b.mem) != 0 {
				t.Fatal("invalid child TID changed guest state or woke waiter")
			}
		})
	}
}
