package emulator

// guestThreadExists consults scheduler state instead of the host task table.
func (e *Emulator) guestThreadExists(tid int) bool {
	if e.kctx != nil && e.kctx.Exited {
		return false
	}
	pid := e.cfg.Pid
	if pid == 0 {
		pid = defaultPid
	}
	if tid == pid {
		return !e.mainExited
	}
	for _, f := range e.fibers {
		if f.tid == tid && f.state != fsDone {
			return true
		}
	}
	return false
}
