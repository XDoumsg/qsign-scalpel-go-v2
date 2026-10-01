package kernel

import (
	"encoding/binary"

	"github.com/sisi0318/gonidbg/internal/emu"
)

// Linux/Android guest constants, independent of the host OS.
const (
	ENOTSOCK    = 88
	ENOPROTOOPT = 92
	solSocket   = 1
	soReuseaddr = 2
	soKeepalive = 9
)

// socketState provides explicit fd identity and local option bookkeeping only.
// There is no transport, peer, bind/reuse behavior, or keepalive timer model.
// sysSocket's existing domain/type/protocol acceptance is unchanged.
type socketState struct {
	reuseaddr bool
	keepalive bool
}

// sysSetsockopt supports only SOL_SOCKET SO_REUSEADDR and SO_KEEPALIVE,
// stored as booleans. All other levels/options (including read-only options)
// return ENOPROTOOPT. No host socket or host networking is involved.
func sysSetsockopt(c *Context, a [6]uint64) int64 {
	f := c.fdTable()[int32(a[0])]
	if f == nil {
		return -EBADF
	}
	if f.socket == nil {
		return -ENOTSOCK
	}
	// ARM64 int and socklen_t arguments use their low 32 bits. Linux rejects
	// lengths whose signed int representation is negative before option lookup.
	length := int32(a[4])
	if length < 0 {
		return -EINVAL
	}
	level, option := int32(a[1]), int32(a[2])
	if level != solSocket || (option != soReuseaddr && option != soKeepalive) {
		return -ENOPROTOOPT
	}
	if length < 4 {
		return -EINVAL
	}
	// Integer options consume just sizeof(int), even with a larger optlen.
	if a[3] == 0 || c.B == nil || !mappedRange(c, a[3], 4, emu.ProtRead) {
		return -EFAULT
	}
	value, err := c.B.MemRead(a[3], 4)
	if err != nil || len(value) != 4 {
		return -EFAULT
	}
	enabled := binary.LittleEndian.Uint32(value) != 0
	if option == soReuseaddr {
		f.socket.reuseaddr = enabled
	} else {
		f.socket.keepalive = enabled
	}
	return 0
}
