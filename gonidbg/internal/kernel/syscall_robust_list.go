package kernel

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/emu"
)

func sysSetRobustList(c *Context, a [6]uint64) int64 {
	if a[1] != 24 {
		return -EINVAL
	}
	// Linux records the pointer; invalid memory is handled during exit traversal.
	if c.robustLists == nil {
		c.robustLists = make(map[int64]uint64)
	}
	c.robustLists[c.tid()] = a[0]
	return 0
}
func sysGetRobustList(c *Context, a [6]uint64) int64 {
	tid := int64(int32(a[0]))
	if tid == 0 {
		tid = c.tid()
	}
	if tid != c.tid() && (c.ThreadExists == nil || !c.ThreadExists(int(tid))) {
		return -3
	}
	if !mappedRange(c, a[1], 8, emu.ProtWrite) || !mappedRange(c, a[2], 8, emu.ProtWrite) {
		return -EFAULT
	}
	var word [8]byte
	binary.LittleEndian.PutUint64(word[:], c.robustLists[tid])
	if err := c.B.MemWrite(a[1], word[:]); err != nil {
		return -EFAULT
	}
	binary.LittleEndian.PutUint64(word[:], 24)
	if err := c.B.MemWrite(a[2], word[:]); err != nil {
		return -EFAULT
	}
	return 0
}

// ReleaseRobustList implements Linux non-PI owner death for at most 2048 nodes.
// PI-tagged nodes are skipped: priority inheritance and PI futexes are unsupported.
func (c *Context) ReleaseRobustList(tid int, wake func(uint64)) {
	head := c.robustLists[int64(tid)]
	delete(c.robustLists, int64(tid))
	if head == 0 {
		return
	}
	read := func(addr uint64, n uint64) []byte {
		if !mappedRange(c, addr, n, emu.ProtRead) {
			return nil
		}
		data, err := c.B.MemRead(addr, n)
		if err != nil || uint64(len(data)) != n {
			return nil
		}
		return data
	}
	h := read(head, 24)
	if h == nil {
		return
	}
	node := binary.LittleEndian.Uint64(h)
	offset := binary.LittleEndian.Uint64(h[8:])
	pending := binary.LittleEndian.Uint64(h[16:])
	release := func(entry uint64) {
		if entry == 0 || entry&1 != 0 {
			return
		}
		addr := entry + offset
		if addr&3 != 0 {
			return
		}
		d := read(addr, 4)
		if d == nil || !mappedRange(c, addr, 4, emu.ProtWrite) {
			return
		}
		old := binary.LittleEndian.Uint32(d)
		if old&0x3fffffff != uint32(tid) {
			return
		}
		binary.LittleEndian.PutUint32(d, (old&0x80000000)|0x40000000)
		if c.B.MemWrite(addr, d) == nil && old&0x80000000 != 0 && wake != nil {
			wake(addr)
		}
	}
	for i := 0; i < 2048 && node & ^uint64(1) != head && node != 0; i++ {
		next := read(node & ^uint64(1), 8)
		if next == nil {
			break
		}
		if node != pending {
			release(node)
		}
		node = binary.LittleEndian.Uint64(next)
	}
	release(pending)
}
