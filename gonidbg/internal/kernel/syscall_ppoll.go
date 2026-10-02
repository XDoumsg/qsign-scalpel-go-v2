package kernel

import (
	"encoding/binary"
	"math"
	"time"

	"github.com/sisi0318/gonidbg/internal/emu"
)

const (
	pollIn     uint16 = 0x001
	pollOut    uint16 = 0x004
	pollErr    uint16 = 0x008
	pollHup    uint16 = 0x010
	pollNval   uint16 = 0x020
	pollRdNorm uint16 = 0x040
	pollWrNorm uint16 = 0x100
)

// pollReadinessCanChange reports whether a descriptor's revents can differ from
// what pollReadiness reports right now.
//
// A socket here is socketState: identity, SO_REUSEADDR/SO_KEEPALIVE flags, and
// the outcome of its last connect. There is no transport and no peer. A failed
// connect is already terminal: readiness reports POLLERR and no rescan can
// change that, so the wait is skipped and the caller learns immediately. A
// successfully connected socket has no data path in this kernel either, so its
// revents are equally constant. On real hardware such a socket would carry data
// or lose its peer and poll would return early; waiting out the full timeout
// here models a state change that this kernel cannot produce.
//
// Everything else is treated as changeable, so the wait is preserved: a pipe
// reader blocks until a writer sends or closes, which is a real transition this
// kernel does model, and an unmapped fd is already reported as POLLNVAL.
func (c *Context) pollReadinessCanChange(fd int32) bool {
	if fd < 0 {
		// A negative fd is ignored outright; it never contributes a transition.
		return false
	}
	f := c.fdTable()[fd]
	if f == nil {
		return false
	}
	return f.socket == nil
}

// pollReadiness models only the transports implemented by this kernel. Pipes
// have an unbounded buffer, hence an open writer is always writable. A socket
// has no peer/transport: it cannot claim data, EOF, or writable transport
// space. A socket whose connect failed reports POLLERR, the way a real kernel
// surfaces a terminal connection error to a polling caller.
func (c *Context) pollReadiness(fd int32, events uint16) uint16 {
	if fd < 0 {
		return 0
	}
	f := c.fdTable()[fd]
	if f == nil {
		return pollNval
	}
	if f.socket != nil {
		if f.socket.conn == connFailed {
			return pollErr
		}
		return 0
	}
	if f.pipe != nil {
		if f.pipeRead {
			var ready uint16
			if len(f.pipe.data) > 0 {
				ready |= events & (pollIn | pollRdNorm)
			}
			if !c.pipeHasEndpoint(f.pipe, false) {
				ready |= pollHup
			}
			return ready
		}
		ready := events & (pollOut | pollWrNorm)
		if !c.pipeHasEndpoint(f.pipe, true) {
			ready |= pollErr
		}
		return ready
	}
	// Regular files (including EOF), directories, and the current immediate
	// character-device model never block. Access mode does not affect poll.
	return events & (pollIn | pollOut | pollRdNorm | pollWrNorm)
}

func (c *Context) pipeHasEndpoint(pair *pipePair, reader bool) bool {
	for _, f := range c.fdTable() {
		if f != nil && f.pipe == pair && f.pipeRead == reader {
			return true
		}
	}
	return false
}

func sysPpoll(c *Context, a [6]uint64) int64 { return ppoll(c, a, false) }

// PollReady validates and scans a suspended ppoll without waiting again.
func (c *Context) PollReady(a [6]uint64) int64 { return ppoll(c, a, true) }

func ppoll(c *Context, a [6]uint64, probe bool) int64 {
	// Linux's syscall nfds is unsigned int; each ARM64 pollfd is exactly
	// {int32 fd; int16 events; int16 revents}, with an 8-byte stride.
	nfds := uint64(uint32(a[1]))
	limit, _ := c.ResourceLimit(RLimitNoFile)
	if nfds > limit.Soft {
		return -EINVAL
	}
	timeout := time.Duration(-1)
	if a[2] != 0 {
		if c.B == nil || !mappedRange(c, a[2], 16, emu.ProtRead) {
			return -EFAULT
		}
		b, err := c.B.MemRead(a[2], 16)
		if err != nil || len(b) != 16 {
			return -EFAULT
		}
		sec, ns := int64(binary.LittleEndian.Uint64(b)), int64(binary.LittleEndian.Uint64(b[8:]))
		if sec < 0 || ns < 0 || ns >= int64(time.Second) {
			return -EINVAL
		}
		// Saturate the host duration rather than wrapping a valid large timeout.
		timeout = time.Duration(math.MaxInt64)
		if sec <= (math.MaxInt64-ns)/int64(time.Second) {
			timeout = time.Duration(sec)*time.Second + time.Duration(ns)
		}
	}
	if a[3] != 0 {
		if a[4] != 8 {
			return -EINVAL
		}
		if c.B == nil || !mappedRange(c, a[3], 8, emu.ProtRead) {
			return -EFAULT
		}
		b, err := c.B.MemRead(a[3], 8)
		if err != nil || len(b) != 8 {
			return -EFAULT
		}
		// Atomic signal-mask replacement across a parked task is not implemented.
		// Do not silently claim that a supplied mask was honored.
		return -ENOSYS
	}
	size := nfds * 8
	var data []byte
	if size != 0 {
		if c.B == nil || a[0] == 0 || !mappedRange(c, a[0], size, emu.ProtRead) {
			return -EFAULT
		}
		var err error
		data, err = c.B.MemRead(a[0], size)
		if err != nil || uint64(len(data)) != size {
			return -EFAULT
		}
		for i := uint64(0); i < nfds; i++ {
			if !mappedRange(c, a[0]+i*8+6, 2, emu.ProtWrite) {
				return -EFAULT
			}
		}
	}
	scan := func() int64 {
		var count int64
		for i := uint64(0); i < nfds; i++ {
			row := data[i*8 : i*8+8]
			ready := c.pollReadiness(int32(binary.LittleEndian.Uint32(row)), binary.LittleEndian.Uint16(row[4:]))
			binary.LittleEndian.PutUint16(row[6:], ready)
			if ready != 0 {
				count++
			}
		}
		return count
	}
	// canChange reports whether the wait could produce a different result than
	// the scan just computed.
	//
	// With no descriptors there is nothing to become ready, but poll(NULL, 0, t)
	// is the standard portable sleep and the timeout itself is the whole
	// contract, so the wait is kept. A descriptor whose revents cannot change
	// (an unpeered socket) is the case where waiting models nothing: on real
	// hardware it would complete its connection and return early, while here the
	// rescan can only repeat the same answer. Every other descriptor keeps the
	// wait, because a pipe really can gain data or lose its writer.
	canChange := nfds == 0
	if !canChange {
		for i := uint64(0); i < nfds; i++ {
			if c.pollReadinessCanChange(int32(binary.LittleEndian.Uint32(data[i*8:]))) {
				canChange = true
				break
			}
		}
	}
	count := scan()
	if count == 0 && timeout != 0 && !probe && canChange {
		if c.PollWait != nil {
			if result := c.PollWait(timeout); result < 0 {
				return result
			}
		} else {
			if timeout < 0 {
				return -ENOSYS
			}
			time.Sleep(timeout)
		}
		count = scan()
	}
	for i := uint64(0); i < nfds; i++ {
		// Only revents is output; fd/events must survive even across a wait hook.
		if !mappedRange(c, a[0]+i*8+6, 2, emu.ProtWrite) {
			return -EFAULT
		}
		if err := c.B.MemWrite(a[0]+i*8+6, data[i*8+6:i*8+8]); err != nil {
			return -EFAULT
		}
	}
	return count
}
