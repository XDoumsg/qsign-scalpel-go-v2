package emulator

import (
	"debug/elf"
	"errors"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/loader"
	"github.com/sisi0318/gonidbg/internal/memory"
)

type phdrCleanupBackend struct {
	dladdrBackend
	start    func(uint64) error
	unmapErr error
	unmapped []uint64
}

func (b *phdrCleanupBackend) Start(addr, _ uint64) error { return b.start(addr) }
func (b *phdrCleanupBackend) MemUnmap(addr, _ uint64) error {
	b.unmapped = append(b.unmapped, addr)
	return b.unmapErr
}
func newPHDRCleanupEmulator() (*Emulator, *phdrCleanupBackend) {
	b := &phdrCleanupBackend{dladdrBackend: dladdrBackend{exceptionBackend: exceptionBackend{regs: map[emu.Reg]uint64{}}, mem: map[uint64]byte{}}}
	m := &Module{Name: "libtest.so", Base: 0x10000, Img: &loader.Image{PHOffset: 64, PHEntrySize: 56, ProgramHeaders: make([]elf.ProgHeader, 3), Segments: []loader.Segment{{FileSz: 4096, MemSz: 4096}}}}
	e := &Emulator{be: b, mem: memory.NewSpace(), modules: []*Module{m}}
	e.mem.Map(m.Base, 4096, 5, m.Name)
	return e, b
}
func TestPHDRCallErrorCleanupOwnership(t *testing.T) {
	e, b := newPHDRCleanupEmulator()
	snapshot := func() uint64 { hostPHDRSnapshot(e, b); return b.regs[emu.RegX0] }
	// A snapshot predating the call may still belong to a live callback.
	previous := snapshot()
	var outer, inner, fiberPtr uint64
	fault := errors.New("callback fault")
	b.start = func(addr uint64) error {
		if addr == 2 {
			inner = snapshot()
			return fault
		}
		outer = snapshot()
		if _, err := e.CallFunc(2); !errors.Is(err, fault) {
			t.Fatalf("nested error=%v", err)
		}
		for _, ptr := range []uint64{outer, inner} {
			if _, ok := e.mem.Find(ptr); !ok {
				t.Fatal("nested error released active snapshot")
			}
		}
		e.curFiber = &fiber{tid: 123}
		fiberPtr = snapshot()
		e.curFiber = nil
		return fault
	}
	if _, err := e.CallFunc(1); !errors.Is(err, fault) {
		t.Fatalf("error=%v", err)
	}
	for _, ptr := range []uint64{outer, inner} {
		if _, ok := e.mem.Find(ptr); ok {
			t.Fatalf("leaked snapshot %x", ptr)
		}
	}
	for _, ptr := range []uint64{previous, fiberPtr} {
		if _, ok := e.mem.Find(ptr); !ok {
			t.Fatalf("released active snapshot %x", ptr)
		}
	}
	if e.phdrCallSnapshots != nil {
		t.Fatal("scope not cleared")
	}
}
func TestPHDRCallCleanupUnmapFailureRetainsLedger(t *testing.T) {
	e, b := newPHDRCleanupEmulator()
	fault := errors.New("callback fault")
	b.unmapErr = errors.New("unmap failed")
	var ptr uint64
	b.start = func(uint64) error { hostPHDRSnapshot(e, b); ptr = b.regs[emu.RegX0]; return fault }
	if _, err := e.CallFunc(1); !errors.Is(err, fault) {
		t.Fatalf("lost original error: %v", err)
	}
	if r, ok := e.mem.Find(ptr); !ok || r.Desc != "phdr-snapshot" {
		t.Fatal("failed unmap removed ledger")
	}
	b.unmapErr = nil
	b.regs[emu.RegX0] = 42
	b.regs[emu.RegX1] = ptr
	hostPHDRRelease(e, b)
	if _, ok := e.mem.Find(ptr); ok {
		t.Fatal("release retry failed")
	}
	if b.regs[emu.RegX0] != 42 {
		t.Fatal("release changed result")
	}
}
func TestPHDRCallSuccessDoesNotSweepSnapshots(t *testing.T) {
	e, b := newPHDRCleanupEmulator()
	var ptr uint64
	b.start = func(uint64) error { hostPHDRSnapshot(e, b); ptr = b.regs[emu.RegX0]; return nil }
	if _, err := e.CallFunc(1); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.mem.Find(ptr); !ok {
		t.Fatal("success swept snapshot")
	}
	if e.phdrCallSnapshots != nil {
		t.Fatal("scope not cleared")
	}
}
func TestPHDRNormalReleaseRemovesCallOwnership(t *testing.T) {
	e, b := newPHDRCleanupEmulator()
	fault := errors.New("later error")
	b.start = func(uint64) error {
		hostPHDRSnapshot(e, b)
		ptr := b.regs[emu.RegX0]
		b.regs[emu.RegX1] = ptr
		hostPHDRRelease(e, b)
		if len(e.phdrCallSnapshots) != 0 {
			t.Fatal("released snapshot still owned")
		}
		return fault
	}
	_, _ = e.CallFunc(1)
	if len(b.unmapped) != 1 {
		t.Fatalf("unmapped %d times", len(b.unmapped))
	}
}
