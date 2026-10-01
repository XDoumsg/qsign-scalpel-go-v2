package kernel

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/emu"
)

// Resolution describes the virtual timespec representation, not measured host
// precision. CPU clocks retain the explicit zero-accounting model.
func sysClockGetres(c *Context, a [6]uint64) int64 {
	id := int32(a[0])
	if id < 0 || id > 7 {
		return -EINVAL
	}
	if a[1] == 0 {
		return 0
	}
	if !mappedRange(c, a[1], 16, emu.ProtWrite) {
		return -EFAULT
	}
	ns := uint64(1)
	if id == 5 || id == 6 {
		ns = 1000000
	}
	var b [16]byte
	binary.LittleEndian.PutUint64(b[8:], ns)
	if err := c.B.MemWrite(a[1], b[:]); err != nil {
		return -EFAULT
	}
	return 0
}
