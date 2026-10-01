package kernel

import (
	"encoding/binary"
	"time"

	"github.com/sisi0318/gonidbg/internal/emu"
)

const (
	saOnstack            = 0x08000000
	saNodefer            = 0x40000000
	saResethand          = 0x80000000
	supportedSignalFlags = 4 | 0x04000000 | saOnstack | saNodefer | saResethand
	sigBlock             = 0
	sigUnblock           = 1
	sigSetmask           = 2
	sigSetSize           = 8 // arm64 kernel ABI, not libc's larger sigset_t

	sigKill = 9
	sigStop = 19
)

// signalMaskState belongs to one Context and is serialized by its cooperative
// scheduler, like the Context fd table. Zero value means all signals unblocked.
// SYS_rt_sigprocmask dispatches here. Cooperative fiber creation/termination
// calls InheritThreadState/ForgetThreadState to manage these per-TID entries.
// Actions are process-wide; pending signals belong to a live TID.
// The emulator bridge delivers one supported handler at each safe boundary.
// Asynchronous default actions remain unsupported.
// There is intentionally no package-global Context map or init-time table patch.
type signalAction struct {
	// arm64 rt_sigaction layout: handler, flags, restorer, mask[1].
	raw [32]byte
}

type signalMaskState struct {
	byTID    map[int64]uint64
	actions  map[uint64]signalAction
	pending  map[int64][]uint64
	waiting  map[int64]signalWaitState
	altstack map[int64]signalAltstack
	active   map[int64]signalFrame
	restorer uint64
}

func (s *signalMaskState) inherit(parentTID, childTID int64) {
	if s.byTID == nil {
		s.byTID = make(map[int64]uint64)
	}
	s.byTID[childTID] = s.byTID[parentTID]
	// Cooperative guest threads share VM; Linux clears their alternate stack.
	delete(s.altstack, childTID)
}

func (s *signalMaskState) forget(tid int64) {
	delete(s.byTID, tid)
	delete(s.pending, tid)
	delete(s.waiting, tid)
	delete(s.altstack, tid)
	if f, ok := s.active[tid]; ok {
		_ = f.cpu.Free()
		delete(s.active, tid)
	}
}

func (s *signalMaskState) procmask(c *Context, a [6]uint64) int64 {
	// Linux checks sigsetsize even for a query, but ignores how if set is NULL.
	if a[3] != sigSetSize {
		return -EINVAL
	}
	tid := c.tid()
	old := s.byTID[tid]
	if a[1] != 0 {
		if !mappedRange(c, a[1], sigSetSize, emu.ProtRead) {
			return -EFAULT
		}
		b, err := c.B.MemRead(a[1], sigSetSize)
		if err != nil || len(b) != sigSetSize {
			return -EFAULT
		}
		requested := binary.LittleEndian.Uint64(b)
		// SIGKILL and SIGSTOP cannot be blocked. Linux silently removes them.
		requested &^= (uint64(1) << (sigKill - 1)) | (uint64(1) << (sigStop - 1))
		next := old
		switch int32(a[0]) { // how is a C int in the kernel ABI
		case sigBlock:
			next |= requested
		case sigUnblock:
			next &^= requested
		case sigSetmask:
			next = requested
		default:
			return -EINVAL
		}
		if s.byTID == nil {
			s.byTID = make(map[int64]uint64)
		}
		// Linux updates the mask before copying the old mask to userspace:
		// an oldset EFAULT must not roll back a successful update.
		s.byTID[tid] = next
	}
	if a[2] != 0 {
		if !mappedRange(c, a[2], sigSetSize, emu.ProtWrite) {
			return -EFAULT
		}
		var b [sigSetSize]byte
		binary.LittleEndian.PutUint64(b[:], old)
		if err := c.B.MemWrite(a[2], b[:]); err != nil {
			return -EFAULT
		}
	}
	return 0
}

// sigaction retains the kernel ABI bytes; it does not install a host handler.
func (s *signalMaskState) sigaction(c *Context, a [6]uint64) int64 {
	sig := uint64(uint32(a[0]))
	if a[3] != sigSetSize || sig == 0 || sig > 64 {
		return -EINVAL
	}
	var next signalAction
	if a[1] != 0 {
		if !mappedRange(c, a[1], 32, emu.ProtRead) {
			return -EFAULT
		}
		b, err := c.B.MemRead(a[1], 32)
		if err != nil || len(b) != 32 {
			return -EFAULT
		}
		copy(next.raw[:], b)
	}
	if a[1] != 0 && (sig == sigKill || sig == sigStop) {
		return -EINVAL
	}
	old := s.actions[sig]
	if a[1] != 0 {
		mask := binary.LittleEndian.Uint64(next.raw[24:])
		mask &^= (1 << (sigKill - 1)) | (1 << (sigStop - 1))
		binary.LittleEndian.PutUint64(next.raw[24:], mask)
		if s.actions == nil {
			s.actions = make(map[uint64]signalAction)
		}
		s.actions[sig] = next
		if binary.LittleEndian.Uint64(next.raw[:]) == 1 {
			for tid, queue := range s.pending {
				kept := queue[:0]
				for _, pending := range queue {
					if pending != sig {
						kept = append(kept, pending)
					}
				}
				s.pending[tid] = kept
			}
		}
	}
	// Like Linux, copying oldact can fail after the new disposition is committed.
	if a[2] != 0 {
		if !mappedRange(c, a[2], 32, emu.ProtWrite) {
			return -EFAULT
		}
		if err := c.B.MemWrite(a[2], old.raw[:]); err != nil {
			return -EFAULT
		}
	}
	return 0
}

func signalThreadExists(c *Context, tid int64) bool {
	if tid <= 0 || c.Exited {
		return false
	}
	if c.ThreadExists != nil {
		return c.ThreadExists(int(tid))
	}
	return tid == int64(c.Pid) || tid == c.tid()
}

func sysTgkill(c *Context, a [6]uint64) int64 {
	tgid, tid, sig := int64(int32(a[0])), int64(int32(a[1])), int64(int32(a[2]))
	if tgid <= 0 || tid <= 0 || sig < 0 || sig > 64 {
		return -EINVAL
	}
	if tgid != int64(c.Pid) || !signalThreadExists(c, tid) {
		return -3
	} // ESRCH
	if sig == 0 {
		return 0
	} // existence probe only
	s := &c.signalMasks
	action := s.actions[uint64(sig)]
	blocked := s.byTID[tid]&(uint64(1)<<(sig-1)) != 0
	handler := binary.LittleEndian.Uint64(action.raw[:])
	if !blocked {
		if handler == 1 {
			return 0
		} // SIG_IGN
		// SIGCHLD has an ignorable default disposition and remains observable
		// through sigwait. Other SIG_DFL signals may queue only when a finite
		// matching wait is currently parked; executing termination is unsupported.
		waiting := false
		if w, ok := s.waiting[tid]; ok && w.mask&(uint64(1)<<(sig-1)) != 0 && time.Now().Before(w.deadline) {
			waiting = true
		}
		if handler == 0 && sig != 17 && !waiting {
			return -ENOSYS
		}
		if handler > 1 && (s.restorer == 0 || binary.LittleEndian.Uint64(action.raw[8:]) & ^uint64(supportedSignalFlags) != 0) {
			return -ENOSYS
		}
	}
	if s.pending == nil {
		s.pending = make(map[int64][]uint64)
	}
	queue := s.pending[tid]
	if sig < 32 {
		for _, pending := range queue {
			if pending == uint64(sig) {
				return 0
			}
		}
	}
	if len(queue) >= 1024 {
		return -EAGAIN
	}
	s.pending[tid] = append(queue, uint64(sig))
	return 0
}

func sysKill(c *Context, a [6]uint64) int64 {
	pid, sig := int64(int32(a[0])), int64(int32(a[1]))
	if sig < 0 || sig > 64 {
		return -EINVAL
	}
	// Process-directed delivery needs a shared pending queue and target selection.
	// Only signal-zero probes are supported for this single-process guest model.
	if pid <= 0 {
		return -ENOSYS
	}
	if pid != int64(c.Pid) || c.Exited {
		return -3
	}
	if sig == 0 {
		return 0
	}
	return -ENOSYS
}
