package kernel

import "github.com/sisi0318/gonidbg/internal/emu"

// mappedRange checks bookkeeping, not backend reads: some engines accept
// unmapped host reads/writes. A zero protection requirement allows PROT_NONE.
//
// A guest that streams a large file calls this once per small chunk, always
// against the same resident buffer, so the common case is a range lying wholly
// inside one region. That case is answered by a single lookup and returned
// before entering the walk, so only a range that genuinely spans a region
// boundary pays for the loop.
func mappedRange(c *Context, addr, size uint64, prot int) bool {
	if size == 0 {
		return true
	}
	if c.Mem == nil || addr+size < addr {
		return false
	}
	end := addr + size
	r, ok := c.Mem.Find(addr)
	if !ok || r.End() <= addr || r.Prot&prot != prot {
		return false
	}
	if r.End() >= end {
		return true
	}
	addr = r.End()
	for addr < end {
		r, ok := c.Mem.Find(addr)
		if !ok || r.End() <= addr || r.Prot&prot != prot {
			return false
		}
		addr = r.End()
	}
	return true
}

// Guest mappings are eagerly backed; we model every mapped page as resident.
// This is not Linux demand paging or host physical residency.
func sysMincore(c *Context, a [6]uint64) int64 {
	const page = uint64(4096)
	const enomem = int64(12)
	addr, length, vec := a[0], a[1], a[2]
	if addr&(page-1) != 0 {
		return -EINVAL
	}
	if length == 0 {
		return 0
	}
	if length > ^uint64(0)-(page-1) {
		return -enomem
	}
	rounded := pageUp(length)
	if !mappedRange(c, addr, rounded, 0) {
		return -enomem
	}
	pages := rounded / page
	if !mappedRange(c, vec, pages, emu.ProtWrite) {
		return -EFAULT
	}
	var block [4096]byte
	for i := range block {
		block[i] = 1
	}
	for pages > 0 {
		n := pages
		if n > uint64(len(block)) {
			n = uint64(len(block))
		}
		if err := c.B.MemWrite(vec, block[:n]); err != nil {
			return -EFAULT
		}
		vec += n
		pages -= n
	}
	return 0
}
