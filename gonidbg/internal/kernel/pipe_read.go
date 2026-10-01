package kernel

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/emu"
)

// readPipeVector validates the vector table and preserves partial-read semantics.
func (c *Context) readPipeVector(f *openFile, iov, cnt uint64) int64 {
	if !f.pipeRead {
		return -EBADF
	}
	if cnt == 0 {
		return 0
	}
	if cnt > 1024 {
		return -EINVAL
	}
	if !mappedRange(c, iov, cnt*16, emu.ProtRead) {
		return -EFAULT
	}
	raw, err := c.B.MemRead(iov, cnt*16)
	if err != nil || uint64(len(raw)) != cnt*16 {
		return -EFAULT
	}
	var requested uint64
	for i := uint64(0); i < cnt; i++ {
		n := binary.LittleEndian.Uint64(raw[i*16+8:])
		if n > uint64(1<<63-1)-requested {
			return -EINVAL
		}
		requested += n
	}
	var total int64
	for i := uint64(0); i < cnt; i++ {
		base := binary.LittleEndian.Uint64(raw[i*16:])
		size := binary.LittleEndian.Uint64(raw[i*16+8:])
		if size == 0 {
			continue
		}
		n := readPipeAvailable(c, f, base, size, f.pos)
		if n < 0 {
			if total == 0 {
				return n
			}
			break
		}
		total += n
		if uint64(n) < size {
			break
		}
	}
	return total
}

const pipeNonblock = uint64(0x800)

// readPipeAvailable never parks. Keeping retries separate prevents readv from
// suspending after it has already copied bytes from an earlier vector.
func readPipeAvailable(c *Context, f *openFile, buf, n uint64, before int64) int64 {
	if f == nil || !f.pipeRead || f.pipe == nil {
		return -EBADF
	}
	if n == 0 {
		return 0
	}
	if len(f.pipe.data) == 0 {
		if c.pipeHasEndpoint(f.pipe, false) {
			return -11
		}
		return 0
	}
	if n > uint64(len(f.pipe.data)) {
		n = uint64(len(f.pipe.data))
	}
	if !mappedRange(c, buf, n, emu.ProtWrite) {
		return -EFAULT
	}
	if err := c.B.MemWrite(buf, f.pipe.data[:n]); err != nil {
		return -EFAULT
	}
	f.pipe.data = append([]byte(nil), f.pipe.data[n:]...)
	f.pos += int64(n)
	c.traceRead(f, 0, buf, n, before, int64(n))
	return int64(n)
}

func (c *Context) waitPipeRead(f *openFile, retry func() int64) int64 {
	result := retry()
	if result != -11 || f.pipeFlags&pipeNonblock != 0 {
		return result
	}
	if c.PipeReadWait == nil {
		return -ENOSYS
	}
	return c.PipeReadWait(retry)
}
