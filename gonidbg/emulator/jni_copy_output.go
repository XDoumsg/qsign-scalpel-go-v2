package emulator

// Backend host writes can bypass guest page protections. isCopy is one byte;
// preflight it before allocating/pinning so failure has no allocation side effect.
func (e *Emulator) validJNICopyOutput(addr uint64) bool {
	if addr == 0 {
		return true
	}
	if e.mem == nil {
		return true
	} // isolated mock environments have no ledger
	r, ok := e.mem.Find(addr)
	if !ok || r.Prot&ProtWrite == 0 {
		e.throwArrayRegionException("java/lang/RuntimeException", "JNI isCopy output is not writable")
		return false
	}
	return true
}
