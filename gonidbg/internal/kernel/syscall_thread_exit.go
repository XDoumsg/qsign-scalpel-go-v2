package kernel

import "github.com/sisi0318/gonidbg/internal/emu"

// ClearChildTID writes the exit notification only to a fully writable guest
// word. The scheduler wakes a waiter only when this write succeeds.
func (c *Context) ClearChildTID(addr uint64) bool {
	if c == nil || c.B == nil || addr == 0 || !mappedRange(c, addr, 4, emu.ProtWrite) {
		return false
	}
	var zero [4]byte
	return c.B.MemWrite(addr, zero[:]) == nil
}

// sysExit terminates only the calling worker. The scheduler normally intercepts
// worker exits to end the fiber; this fallback still must not set process Exited.
// Main-thread exit keeps the single-main-call runtime's process-exit behavior.
func sysExit(c *Context, a [6]uint64) int64 {
	if tid := int(c.tid()); tid != c.Pid {
		c.ForgetThreadState(tid)
		_ = c.B.Stop()
		return 0
	}
	return sysExitGroup(c, a)
}
