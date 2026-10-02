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

// socketConnState records whether a connect attempt on this socket failed.
//
// There is still no real peer, no bind/listen, and no data path. What is
// modeled is the outcome a real connect() would have reached. This kernel has
// no listener for any address a guest can name, so every connect fails; the
// state carries that failure to readiness and I/O. Without it, connect could
// claim success while every subsequent readiness check reported "never ready",
// which no real kernel does and which strands a polling caller forever.
type socketConnState int

const (
	// connUnconnected is a freshly created socket: connect has not been called,
	// so nothing has failed yet.
	connUnconnected socketConnState = iota
	// connFailed is a connect() that failed. The descriptor keeps the error of
	// the failed attempt and reports it through readiness and I/O.
	connFailed
)

// socketState provides explicit fd identity, local option bookkeeping, and the
// outcome of the most recent connect. There is no transport, peer, bind/reuse
// behavior, or keepalive timer model. sysSocket's existing domain/type/protocol
// acceptance is unchanged.
type socketState struct {
	reuseaddr bool
	keepalive bool
	conn      socketConnState
	// connErrno is the positive errno connect failed with, meaningful only when
	// conn == connFailed. poll readiness surfaces it as POLLERR so a waiting
	// caller observes the failure instead of a readiness timeout.
	connErrno int32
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
