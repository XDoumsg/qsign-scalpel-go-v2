package kernel

import (
	"encoding/binary"

	"github.com/sisi0318/gonidbg/internal/emu"
)

func sysSchedGetaffinity(c *Context, a [6]uint64) int64 {
	// Fixed eight-CPU guest model; ARM64 exposes a native-word mask.
	n := a[1]
	if n < 8 || n%8 != 0 {
		return -EINVAL
	}
	target := int(int32(a[0]))
	if target != 0 {
		exists := target > 0 && (target == c.Pid || int64(target) == c.tid())
		if c.ThreadExists != nil {
			exists = target > 0 && c.ThreadExists(target)
		}
		if !exists {
			return -3
		} // guest ESRCH
	}
	if a[2] == 0 || !mappedRange(c, a[2], 8, emu.ProtWrite) {
		return -EFAULT
	}
	var mask [8]byte
	mask[0] = 0xFF
	if err := c.B.MemWrite(a[2], mask[:]); err != nil {
		return -EFAULT
	}
	return 8
}

func sysStatx(c *Context, a [6]uint64) int64 {
	path, e := c.filePathAt(a[0], c.readCStr(a[1]))
	if e != 0 {
		return e
	}
	var size int64
	var object *fileObject
	dir, dirErr := c.directory(path)
	if dirErr != nil {
		return -int64(errnoFromError(dirErr, ENOENT))
	}
	isDir := dir != nil
	if isDir {
		object = dir
		size = 4096
	} else {
		var data []byte
		var err error
		object, data, err = c.resolveFile(path)
		if err != nil {
			return -int64(errnoFromError(err, ENOENT))
		}
		size = int64(len(data))
	}
	var st [256]byte
	if object != nil {
		binary.LittleEndian.PutUint64(st[32:], object.inode)
	}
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
