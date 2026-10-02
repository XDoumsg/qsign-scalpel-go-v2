package kernel

import "github.com/sisi0318/gonidbg/internal/emu"

const (
	prSetName = 15
	prGetName = 16

	// prSetVMA is Linux PR_SET_VMA ("AVMS": 0x53564d41 read as little-endian
	// bytes). It sets an attribute on a range of virtual memory areas, and is
	// how Android's libc attaches a human-readable name to an anonymous
	// mapping (bionic's anon_vma_naming.h calls it right after mmap).
	prSetVMA = 0x53564d41
	// prSetVMAAnonName is the only attribute PR_SET_VMA accepts.
	prSetVMAAnonName = 0
)

// prctlState belongs to one Context, never to a package-global PID map.
// Integration: add `prctl prctlState` to Context and dispatch SYS_prctl to
// func(c *Context, a [6]uint64) int64 { return c.prctl.handle(c, a) }.
// The owner may seed initialName from its guest process profile. A zero value
// uses an empty name until SET_NAME; no host process name is exposed.
// Like Context's fd table, access is serialized by the cooperative scheduler.
// Clone inheritance and removal on thread exit require scheduler integration.
type prctlState struct {
	initialName [16]byte
	names       map[int64][16]byte
}

// setVMA implements PR_SET_VMA. The only attribute Linux accepts is
// PR_SET_VMA_ANON_NAME, which attaches a debug name to an anonymous mapping.
//
// Names are diagnostic only: nothing in the kernel's behaviour depends on them,
// so there is no state to keep. The arguments still have to be validated the
// way the kernel does, so a caller that branches on the result sees the same
// answer it would on a device.
func (s *prctlState) setVMA(c *Context, a [6]uint64) int64 {
	// prctl's option and attr arguments are ints; addr and size are unsigned
	// long. A caller passing a truncated/garbage attr must not be accepted.
	if int32(a[1]) != prSetVMAAnonName {
		return -EINVAL
	}
	// The range must be mapped, mirroring the kernel's check that the VMAs
	// named actually exist. A zero size names nothing and is accepted.
	if a[3] != 0 && !mappedRange(c, a[2], a[3], 0) {
		return -EINVAL
	}
	// A NULL name resets the attribute; a non-NULL one must be readable.
	if a[4] != 0 && !mappedRange(c, a[4], 1, emu.ProtRead) {
		return -EFAULT
	}
	return 0
}

func (s *prctlState) handle(c *Context, a [6]uint64) int64 {
	// Linux prctl's option is an int; the remaining arguments are unsigned long.
	switch int32(a[0]) {
	case prSetName:
		var name [16]byte
		// strncpy_from_user reads up to TASK_COMM_LEN, stopping at NUL. A short
		// name at a mapping boundary must not require 16 readable bytes.
		for i := range name {
			addr := a[1] + uint64(i)
			if a[1] == 0 || addr < a[1] || !mappedRange(c, addr, 1, emu.ProtRead) {
				return -EFAULT
			}
			b, err := c.B.MemRead(addr, 1)
			if err != nil || len(b) != 1 {
				return -EFAULT
			}
			name[i] = b[0]
			if b[0] == 0 {
				break
			}
		}
		name[15] = 0
		if s.names == nil {
			s.names = make(map[int64][16]byte)
		}
		s.names[c.tid()] = name
		return 0
	case prGetName:
		if a[1] == 0 || !mappedRange(c, a[1], 16, emu.ProtWrite) {
			return -EFAULT
		}
		name, ok := s.names[c.tid()]
		if !ok {
			name = s.initialName
			name[15] = 0
		}
		if err := c.B.MemWrite(a[1], name[:]); err != nil {
			return -EFAULT
		}
		return 0
	case prSetVMA:
		return s.setVMA(c, a)
	default:
		// Unsupported options must not claim success for state changes we do
		// not implement.
		return -EINVAL
	}
}
