package emulator

import "encoding/binary"

// programHeaderInfo builds the initial ABI prefix of Elf64 dl_phdr_info.
// The callback size is 32: optional TLS and loader-counter fields are absent.
// Only tables still present in mapped guest memory can be published.
func (e *Emulator) programHeaderInfo(m *Module) ([]byte, bool) {
	if e == nil || e.mem == nil || m == nil || m.Img == nil || m.Img.PHEntrySize != 56 || len(m.Img.ProgramHeaders) > 65535 {
		return nil, false
	}
	offset, ok := m.Img.MappedPHDR()
	if !ok || m.Base+offset < m.Base {
		return nil, false
	}
	addr := m.Base + offset
	size := uint64(len(m.Img.ProgramHeaders)) * uint64(m.Img.PHEntrySize)
	if addr+size < addr {
		return nil, false
	}
	for p := addr; p < addr+size; {
		r, exists := e.mem.Find(p)
		if !exists || r.End() <= p || r.Desc != m.Name || r.Prot&1 == 0 {
			return nil, false
		}
		p = r.End()
	}
	ptr, ok := e.internModuleString(m, moduleGuestName(m))
	if !ok {
		return nil, false
	}
	info := make([]byte, 32)
	binary.LittleEndian.PutUint64(info, m.Base)
	binary.LittleEndian.PutUint64(info[8:], ptr)
	binary.LittleEndian.PutUint64(info[16:], addr)
	binary.LittleEndian.PutUint16(info[24:], uint16(len(m.Img.ProgramHeaders)))
	return info, true
}
