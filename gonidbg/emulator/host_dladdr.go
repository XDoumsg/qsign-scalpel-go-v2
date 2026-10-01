package emulator

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/emu"
)

// Cache only strings successfully mapped and written to the guest.
func (e *Emulator) internModuleString(m *Module, s string) (uint64, bool) {
	if p := m.dlStrings[s]; p != 0 {
		return p, true
	}
	data := append([]byte(s), 0)
	size := pageUp(uint64(len(data)))
	p, err := e.mem.MmapChecked(size, emu.ProtRead|emu.ProtWrite, "module-string")
	if err != nil {
		return 0, false
	}
	if err := e.be.MemMap(p, size, emu.ProtRead|emu.ProtWrite); err != nil {
		e.mem.Munmap(p, size)
		return 0, false
	}
	if err := e.be.MemWrite(p, data); err != nil {
		if e.be.MemUnmap(p, size) == nil {
			e.mem.Munmap(p, size)
		}
		return 0, false
	}
	if m.dlStrings == nil {
		m.dlStrings = map[string]uint64{}
	}
	m.dlStrings[s] = p
	return p, true
}

func hostDladdr(e *Emulator, b emu.Backend) {
	addr, _ := b.RegRead(emu.RegX0)
	out, _ := b.RegRead(emu.RegX1)
	_ = b.RegWrite(emu.RegX0, 0)
	m := e.ModuleForAddress(addr)
	if m == nil || out == 0 {
		return
	}
	namePtr, ok := e.internModuleString(m, moduleGuestName(m))
	if !ok {
		return
	}
	var info [32]byte
	binary.LittleEndian.PutUint64(info[:], namePtr)
	binary.LittleEndian.PutUint64(info[8:], m.Base)
	symbol, symbolAddr := moduleSymbolAt(m, addr)
	if symbol != "" {
		symbolPtr, ok := e.internModuleString(m, symbol)
		if !ok {
			return
		}
		binary.LittleEndian.PutUint64(info[16:], symbolPtr)
		binary.LittleEndian.PutUint64(info[24:], symbolAddr)
	}
	if err := b.MemWrite(out, info[:]); err != nil {
		return
	}
	_ = b.RegWrite(emu.RegX0, 1)
}
