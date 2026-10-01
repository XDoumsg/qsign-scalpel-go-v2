package emulator

import (
	"encoding/binary"
	"errors"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

type allocationFailureBackend struct {
	phdrCleanupBackend
	failMap, failWrite bool
	writes             int
}

func (b *allocationFailureBackend) MemMap(uint64, uint64, int) error {
	if b.failMap {
		return errors.New("map failed")
	}
	return nil
}
func (b *allocationFailureBackend) MemWrite(a uint64, p []byte) error {
	b.writes++
	if b.failWrite {
		return errors.New("write failed")
	}
	return b.dladdrBackend.MemWrite(a, p)
}
func (b *allocationFailureBackend) MemRead(a, n uint64) ([]byte, error) {
	p := make([]byte, n)
	for i := range p {
		p[i] = b.mem[a+uint64(i)]
	}
	return p, nil
}
func TestMallocHonorsGuestAddressSpaceLimit(t *testing.T) {
	e, base := newPHDRCleanupEmulator()
	b := &allocationFailureBackend{phdrCleanupBackend: *base}
	e.be = b
	e.kctx = &kernel.Context{B: b, Mem: e.mem}
	if err := e.mem.Map(0x2000, 4096, 3, "rlimit-args"); err != nil {
		t.Fatal(err)
	}
	var limits [16]byte
	binary.LittleEndian.PutUint64(limits[:], 8192)
	binary.LittleEndian.PutUint64(limits[8:], ^uint64(0))
	if err := b.MemWrite(0x2000, limits[:]); err != nil {
		t.Fatal(err)
	}
	for r, v := range map[emu.Reg]uint64{emu.RegX8: kernel.SYS_prlimit64, emu.RegX0: 0, emu.RegX1: kernel.RLimitAS, emu.RegX2: 0x2000, emu.RegX3: 0} {
		b.RegWrite(r, v)
	}
	e.kctx.Dispatch()
	if b.regs[emu.RegX0] != 0 {
		t.Fatalf("prlimit=%d", int64(b.regs[emu.RegX0]))
	}
	before := len(e.mem.Regions())
	if e.Malloc(1) != 0 || len(e.mem.Regions()) != before {
		t.Fatal("malloc bypassed AS cap")
	}
	e.mem.Munmap(0x2000, 4096)
	if a := e.Malloc(1); a == 0 {
		t.Fatal("malloc failed after capacity released")
	}
}

func TestAllocFailureKeepsLedgerConsistent(t *testing.T) {
	for _, mode := range []string{"zero", "overflow", "map", "write", "cleanup"} {
		t.Run(mode, func(t *testing.T) {
			_, base := newPHDRCleanupEmulator()
			b := &allocationFailureBackend{phdrCleanupBackend: *base}
			e := &Emulator{be: b, mem: memory.NewSpace()}
			var got uint64
			switch mode {
			case "zero":
				got = e.Alloc(0, 3)
			case "overflow":
				got = e.Alloc(^uint64(0), 3)
			case "map":
				b.failMap = true
				got = e.WriteScratch([]byte("x"))
			case "write":
				b.failWrite = true
				got = e.WriteScratch([]byte("x"))
			case "cleanup":
				b.failWrite = true
				b.unmapErr = errors.New("cleanup failed")
				got = e.WriteScratch([]byte("x"))
			}
			if got != 0 {
				t.Fatalf("failed allocation returned %x", got)
			}
			want := 0
			if mode == "cleanup" {
				want = 1
			}
			if len(e.mem.Regions()) != want {
				t.Fatal(e.mem.Regions())
			}
			if mode == "map" && b.writes != 0 {
				t.Fatal("scratch wrote through null allocation")
			}
		})
	}
}
