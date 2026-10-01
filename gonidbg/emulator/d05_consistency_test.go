package emulator

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/loader"
	"github.com/sisi0318/gonidbg/internal/memory"
)

// An independent backend for D05; no native engine or other task's fixtures.
type d05Backend struct {
	emu.Backend
	regs               map[emu.Reg]uint64
	bytes              map[uint64]byte
	failMap, failWrite bool
}

func (b *d05Backend) RegRead(r emu.Reg) (uint64, error)  { return b.regs[r], nil }
func (b *d05Backend) RegWrite(r emu.Reg, v uint64) error { b.regs[r] = v; return nil }
func (b *d05Backend) MemMap(uint64, uint64, int) error {
	if b.failMap {
		return errors.New("map failed")
	}
	return nil
}
func (b *d05Backend) MemUnmap(uint64, uint64) error { return nil }
func (b *d05Backend) MemWrite(a uint64, data []byte) error {
	if b.failWrite {
		return errors.New("write failed")
	}
	for i, v := range data {
		b.bytes[a+uint64(i)] = v
	}
	return nil
}
func (b *d05Backend) word(a uint64) uint64 {
	var data [8]byte
	for i := range data {
		data[i] = b.bytes[a+uint64(i)]
	}
	return binary.LittleEndian.Uint64(data[:])
}
func (b *d05Backend) text(a uint64) string {
	var data []byte
	for b.bytes[a] != 0 {
		data = append(data, b.bytes[a])
		a++
	}
	return string(data)
}
func d05Fixture(t *testing.T) (*Emulator, *Module, *d05Backend) {
	t.Helper()
	b := &d05Backend{regs: map[emu.Reg]uint64{}, bytes: map[uint64]byte{}}
	m := &Module{Name: "/host/private/libtest.so", Base: 0x10000, Img: &loader.Image{PHOffset: 64, PHEntrySize: 56, ProgramHeaders: make([]elf.ProgHeader, 2), Segments: []loader.Segment{{FileSz: 4096, MemSz: 4096}}}}
	e := &Emulator{be: b, mem: memory.NewSpace(), modules: []*Module{m}}
	if err := e.mem.Map(m.Base, 4096, emu.ProtRead, m.Name); err != nil {
		t.Fatal(err)
	}
	return e, m, b
}
func TestD05ModuleRangeRejectsOverflow(t *testing.T) {
	e, m, _ := d05Fixture(t)
	// Adding this virtual address to the bias wraps back to 0x10000.
	m.Base = 0x20000
	m.Img.Segments[0] = loader.Segment{Vaddr: ^uint64(0) - 0xffff, MemSz: 4096}
	if e.ModuleForAddress(0x10000) != nil {
		t.Fatal("wrapped segment claimed low address")
	}
	if strings.Contains(e.ProcMaps(), "libtest.so") {
		t.Fatal("maps published wrapped module")
	}
}
func TestD05ModuleIdentityConsistent(t *testing.T) {
	for _, guest := range []string{"", "/system/lib64/libtest.so"} {
		t.Run(guest, func(t *testing.T) {
			e, m, b := d05Fixture(t)
			m.GuestPath = guest
			want := guest
			if want == "" {
				want = "libtest.so"
			}
			b.regs[emu.RegX0], b.regs[emu.RegX1] = m.Base, 0x9000
			hostDladdr(e, b)
			if b.regs[emu.RegX0] != 1 || b.text(b.word(0x9000)) != want {
				t.Fatal("dladdr identity")
			}
			info, ok := e.programHeaderInfo(m)
			if !ok || b.text(binary.LittleEndian.Uint64(info[8:])) != want {
				t.Fatal("phdr identity")
			}
			if text := e.ProcMaps(); !strings.Contains(text, " "+want+"\n") || strings.Contains(text, "/host/private") {
				t.Fatalf("maps: %s", text)
			}
		})
	}
}
func TestD05StringAllocationFailure(t *testing.T) {
	for _, operation := range []string{"map", "write"} {
		t.Run(operation, func(t *testing.T) {
			e, m, b := d05Fixture(t)
			b.failMap, b.failWrite = operation == "map", operation == "write"
			b.regs[emu.RegX0], b.regs[emu.RegX1] = m.Base, 0x9000
			hostDladdr(e, b)
			if b.regs[emu.RegX0] != 0 {
				t.Fatal("dladdr succeeded with invalid string")
			}
			if _, ok := e.programHeaderInfo(m); ok {
				t.Fatal("phdr published invalid string")
			}
			if len(m.dlStrings) != 0 {
				t.Fatal("cached failed allocation")
			}
			if len(e.mem.Regions()) != 1 {
				t.Fatal("failed allocation leaked ledger mapping")
			}
			b.failMap, b.failWrite = false, false
			if _, ok := e.programHeaderInfo(m); !ok {
				t.Fatal("failed allocation prevented retry")
			}
		})
	}
}
func TestD05SnapshotAvoidsFixedMapping(t *testing.T) {
	e, m, b := d05Fixture(t)
	// Precache a name so the next allocation is the snapshot itself.
	m.dlStrings = map[string]uint64{"libtest.so": 0x8000, m.Name: 0x8000}
	if err := e.mem.Map(memory.MmapBase, 4096, emu.ProtRead, "fixed"); err != nil {
		t.Fatal(err)
	}
	hostPHDRSnapshot(e, b)
	ptr := b.regs[emu.RegX0]
	if ptr == 0 || ptr == memory.MmapBase || b.regs[emu.RegX1] != 1 {
		t.Fatalf("snapshot ptr=%x count=%d", ptr, b.regs[emu.RegX1])
	}
	b.regs[emu.RegX0], b.regs[emu.RegX1] = 7, ptr
	hostPHDRRelease(e, b)
	if b.regs[emu.RegX0] != 7 {
		t.Fatal("release changed callback result")
	}
	if r, ok := e.mem.Find(memory.MmapBase); !ok || r.Desc != "fixed" {
		t.Fatal("lost fixed mapping")
	}
	if _, ok := e.mem.Find(ptr); ok {
		t.Fatal("snapshot not released")
	}
}
