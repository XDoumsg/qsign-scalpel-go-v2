package kernel

import (
	"encoding/binary"
	"fmt"
)

func sysSchedGetaffinity(c *Context, a [6]uint64) int64 {
	n := a[1] // cpusetsize
	if n == 0 {
		return -EINVAL
	}
	if n > 8 {
		n = 8
	}
	mask := make([]byte, n)
	mask[0] = 0xFF // CPUs 0..7 online
	c.B.MemWrite(a[2], mask)
	return int64(n)
}

func sysStatx(c *Context, a [6]uint64) int64 {
	path := c.readCStr(a[1])
	var size int64 = -1
	isDir := c.dirs[path]
	switch {
	case isDir:
		size = 4096
	default:
		if data, err := c.VFS.Read(path); err == nil {
			size = int64(len(data))
		} else if w, ok := c.wstore()[path]; ok {
			size = int64(len(w))
		} else if err != nil {
			errno := errnoFromError(err, ENOENT)
			if c.Verbose {
				fmt.Printf("[statx] %q -> errno=%d\n", path, errno)
			}
			return -int64(errno)
		}
	}
	if size < 0 {
		if c.Verbose {
			fmt.Printf("[statx] %q -> ENOENT\n", path)
		}
		return -ENOENT
	}
	var st [256]byte
	mode := uint16(0x81a4) // S_IFREG|0644
	if isDir {
		mode = 0x41ed // S_IFDIR|0755
	}
	binary.LittleEndian.PutUint32(st[0:], 0x7ff)                   // stx_mask (basic)
	binary.LittleEndian.PutUint32(st[4:], 0x1000)                  // stx_blksize
	binary.LittleEndian.PutUint32(st[16:], 1)                      // stx_nlink
	binary.LittleEndian.PutUint16(st[28:], mode)                   // stx_mode
	binary.LittleEndian.PutUint64(st[40:], uint64(size))           // stx_size
	binary.LittleEndian.PutUint64(st[48:], uint64((size+511)/512)) // stx_blocks
	c.B.MemWrite(a[4], st[:])
	return 0
}
