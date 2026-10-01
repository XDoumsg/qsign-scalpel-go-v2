package kernel

import (
	"encoding/binary"

	"github.com/sisi0318/gonidbg/internal/emu"
)

const (
	ENOMEM             = 12
	ssOnstack          = 1
	ssDisable          = 2
	signalStackSize    = 24   // AArch64 stack_t: pointer, int flags, padding, size_t
	minSignalStackSize = 5120 // AArch64 UAPI MINSIGSTKSZ
)

type signalAltstack struct{ base, size uint64 }

// Linux's downward-growing stack includes the top and excludes the base.
func (s signalAltstack) contains(sp uint64) bool {
	return s.size != 0 && sp > s.base && sp-s.base <= s.size
}
func (s signalAltstack) flags(sp uint64) uint32 {
	if s.size == 0 {
		return ssDisable
	}
	if s.contains(sp) {
		return ssOnstack
	}
	return 0
}
func (s signalAltstack) encode(dst []byte, sp uint64) {
	binary.LittleEndian.PutUint64(dst, s.base)
	binary.LittleEndian.PutUint32(dst[8:], s.flags(sp))
	binary.LittleEndian.PutUint64(dst[16:], s.size)
}

// SS_AUTODISARM is not supported by the immutable, single-active-frame bridge.
// Registration does not probe the stack mapping; delivery checks actual writes.
func sysSigaltstack(c *Context, a [6]uint64) int64 {
	s, tid := &c.signalMasks, c.tid()
	if a[0] == 0 && a[1] == 0 {
		return 0
	}
	var next signalAltstack
	var flags uint32
	if a[0] != 0 {
		if !mappedRange(c, a[0], signalStackSize, emu.ProtRead) {
			return -EFAULT
		}
		data, err := c.B.MemRead(a[0], signalStackSize)
		if err != nil || len(data) != signalStackSize {
			return -EFAULT
		}
		next = signalAltstack{binary.LittleEndian.Uint64(data), binary.LittleEndian.Uint64(data[16:])}
		flags = binary.LittleEndian.Uint32(data[8:])
	}
	sp, err := c.B.RegRead(emu.RegSP)
	if err != nil {
		return -EFAULT
	}
	old := s.altstack[tid]
	if a[0] != 0 {
		if old.contains(sp) {
			return -EPERM
		}
		switch flags {
		case ssDisable:
			next = signalAltstack{}
		case 0, ssOnstack: // Linux accepts SS_ONSTACK as an installation flag.
			if next.size < minSignalStackSize {
				return -ENOMEM
			}
			// Reject a wrapping range rather than installing an unusable stack.
			if next.base > ^uint64(0)-next.size {
				return -EINVAL
			}
		default:
			return -EINVAL
		}
		if s.altstack == nil {
			s.altstack = make(map[int64]signalAltstack)
		}
		s.altstack[tid] = next
	}
	// Linux commits a valid update before copying the previous stack out.
	if a[1] != 0 {
		if !mappedRange(c, a[1], signalStackSize, emu.ProtWrite) {
			return -EFAULT
		}
		var data [signalStackSize]byte
		old.encode(data[:], sp)
		if err := c.B.MemWrite(a[1], data[:]); err != nil {
			return -EFAULT
		}
	}
	return 0
}
