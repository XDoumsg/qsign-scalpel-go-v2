package emulator

// Check the guest ledger before host reads, which may bypass page protections.
func (e *Emulator) jniReadableRange(addr, size uint64) bool {
	if size == 0 {
		return true
	}
	if e.mem == nil || addr+size < addr {
		return false
	}
	end := addr + size
	for addr < end {
		r, ok := e.mem.Find(addr)
		if !ok || r.Prot&ProtRead == 0 || r.End() <= addr {
			return false
		}
		if r.End() >= end {
			return true
		}
		addr = r.End()
	}
	return true
}
