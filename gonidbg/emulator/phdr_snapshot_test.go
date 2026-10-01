package emulator

import (
	"debug/elf"
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/loader"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestProgramHeaderInfoUsesMappedTable(t *testing.T) {
	b := &dladdrBackend{exceptionBackend: exceptionBackend{regs: map[emu.Reg]uint64{}}, mem: map[uint64]byte{}}
	m := &Module{Name: "libtest.so", Base: 0x10000, Img: &loader.Image{PHOffset: 64, PHEntrySize: 56, ProgramHeaders: make([]elf.ProgHeader, 3), Segments: []loader.Segment{{FileSz: 4096, MemSz: 4096}}}}
	e := &Emulator{be: b, mem: memory.NewSpace(), modules: []*Module{m}}
	e.mem.Map(m.Base, 4096, 5, m.Name)
	info, ok := e.programHeaderInfo(m)
	if !ok || len(info) != 32 || binary.LittleEndian.Uint64(info) != m.Base || binary.LittleEndian.Uint64(info[16:]) != 0x10040 || binary.LittleEndian.Uint16(info[24:]) != 3 {
		t.Fatalf("info=%x ok=%v", info, ok)
	}
	ptr := binary.LittleEndian.Uint64(info[8:])
	if b.mem[ptr] != 'l' {
		t.Fatal("bad guest name")
	}
	e.mem.Munmap(m.Base, 4096)
	if _, ok := e.programHeaderInfo(m); ok {
		t.Fatal("published removed table")
	}
}
