package emulator

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/loader"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

type dladdrBackend struct {
	exceptionBackend
	mem map[uint64]byte
}

func (b *dladdrBackend) MemMap(uint64, uint64, int) error { return nil }
func (b *dladdrBackend) MemWrite(a uint64, d []byte) error {
	for i, v := range d {
		b.mem[a+uint64(i)] = v
	}
	return nil
}
func TestDladdrStructureAndNoHostPath(t *testing.T) {
	b := &dladdrBackend{exceptionBackend: exceptionBackend{regs: map[emu.Reg]uint64{}}, mem: map[uint64]byte{}}
	m := &Module{Name: "libtest.so", Base: 0x10000, Img: &loader.Image{Path: "/Users/private/libtest.so", Segments: []loader.Segment{{MemSz: 4096}}, Exports: map[string]uint64{"entry": 0x100}}}
	e := &Emulator{be: b, mem: memory.NewSpace(), modules: []*Module{m}}
	e.mem.Map(m.Base, 4096, 5, m.Name)
	b.regs[emu.RegX0] = 0x10100
	b.regs[emu.RegX1] = 0x9000
	hostDladdr(e, b)
	if b.regs[emu.RegX0] != 1 {
		t.Fatal("missing module")
	}
	word := func(a uint64) uint64 {
		d := make([]byte, 8)
		for i := range d {
			d[i] = b.mem[a+uint64(i)]
		}
		return binary.LittleEndian.Uint64(d)
	}
	str := func(a uint64) string {
		var d []byte
		for b.mem[a] != 0 {
			d = append(d, b.mem[a])
			a++
		}
		return string(d)
	}
	if str(word(0x9000)) != "libtest.so" || word(0x9008) != m.Base || str(word(0x9010)) != "entry" || word(0x9018) != 0x10100 {
		t.Fatal("wrong Dl_info")
	}
	b.regs[emu.RegX0] = 0x20000
	hostDladdr(e, b)
	if b.regs[emu.RegX0] != 0 {
		t.Fatal("claimed unknown address")
	}
}
