package kernel

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/emu"
	"time"
)

const EINTR = 4

type signalWaitState struct {
	mask     uint64
	deadline time.Time
}

func sysSigtimedwait(c *Context, a [6]uint64) int64 {
	if a[3] != sigSetSize {
		return -EINVAL
	}
	if !mappedRange(c, a[0], 8, emu.ProtRead) {
		return -EFAULT
	}
	b, err := c.B.MemRead(a[0], 8)
	if err != nil || len(b) != 8 {
		return -EFAULT
	}
	mask := binary.LittleEndian.Uint64(b) &^ (1 << (sigKill - 1)) &^ (1 << (sigStop - 1))
	duration := time.Duration(-1)
	if a[2] != 0 {
		if !mappedRange(c, a[2], 16, emu.ProtRead) {
			return -EFAULT
		}
		timeout, err := c.B.MemRead(a[2], 16)
		if err != nil || len(timeout) != 16 {
			return -EFAULT
		}
		sec, ns := int64(binary.LittleEndian.Uint64(timeout)), int64(binary.LittleEndian.Uint64(timeout[8:]))
		if sec < 0 || ns < 0 || ns >= 1000000000 {
			return -EINVAL
		}
		// Saturate valid large Linux timeouts instead of overflowing Duration.
		duration = time.Duration(1<<63 - 1)
		if sec <= (int64(duration)-ns)/int64(time.Second) {
			duration = time.Duration(sec)*time.Second + time.Duration(ns)
		}
	}
	tid := c.tid()
	retry := func() int64 { return c.consumeWaitSignal(tid, mask, a[1]) }
	if ret := retry(); ret != -EAGAIN || duration == 0 {
		return ret
	}
	if duration < 0 || c.SignalWait == nil {
		return -ENOSYS // indefinite waits / execution without a scheduler hook
	}
	s := &c.signalMasks
	if s.waiting == nil {
		s.waiting = make(map[int64]signalWaitState)
	}
	deadline := time.Now().Add(duration)
	s.waiting[tid] = signalWaitState{mask: mask, deadline: deadline}
	ret := c.SignalWait(duration, func() int64 {
		ret := retry()
		if ret != -EAGAIN || !time.Now().Before(deadline) {
			delete(s.waiting, tid)
		}
		return ret
	}, func() bool {
		if c.signalWaitInterrupted(tid, mask) {
			delete(s.waiting, tid)
			return true
		}
		return false
	})
	if ret != 0 {
		delete(s.waiting, tid)
	}
	return ret
}

// signalWaitInterrupted inspects without dequeuing or delivering. Blocked and
// explicitly ignored signals cannot interrupt; the wait set is handled by retry.
// The captured TID matters while another fiber is current at a scheduler boundary.
func (c *Context) signalWaitInterrupted(tid int64, mask uint64) bool {
	s := &c.signalMasks
	for _, sig := range s.pending[tid] {
		bit := uint64(1) << (sig - 1)
		action := s.actions[sig]
		if bit&(mask|s.byTID[tid]) == 0 && binary.LittleEndian.Uint64(action.raw[:]) != 1 {
			return true
		}
	}
	return false
}

// Capture the waiting thread and copied mask, not the scheduler's current TID
// or mutable guest sigset. This runs only after the backend has stopped.
func (c *Context) consumeWaitSignal(tid int64, mask, infoAddr uint64) int64 {
	s := &c.signalMasks
	queue := s.pending[tid]
	selected := -1
	for i, sig := range queue {
		if mask&(uint64(1)<<(sig-1)) != 0 && (selected < 0 || sig < queue[selected]) {
			selected = i
		}
	}
	if selected < 0 {
		return -EAGAIN
	}
	sig := queue[selected]
	// Linux dequeues before copying siginfo, including when copyout fails.
	s.pending[tid] = append(queue[:selected], queue[selected+1:]...)
	if infoAddr != 0 {
		if !mappedRange(c, infoAddr, 128, emu.ProtWrite) {
			return -EFAULT
		}
		var info [128]byte
		binary.LittleEndian.PutUint32(info[:], uint32(sig))
		binary.LittleEndian.PutUint32(info[8:], 0xfffffffa) // SI_TKILL = -6
		binary.LittleEndian.PutUint32(info[16:], uint32(c.Pid))
		binary.LittleEndian.PutUint32(info[20:], uint32(c.uid()))
		if err := c.B.MemWrite(infoAddr, info[:]); err != nil {
			return -EFAULT
		}
	}
	return int64(sig)
}
