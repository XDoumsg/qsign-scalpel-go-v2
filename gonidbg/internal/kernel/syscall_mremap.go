package kernel

import "github.com/sisi0318/gonidbg/internal/memory"

// sysMremap supports complete, uniformly protected anonymous/private-file mmap
// regions. Fixed-destination moves, DONTUNMAP and old_size=0 duplication remain
// explicitly unsupported.
func sysMremap(c *Context, a [6]uint64) int64 {
	addr, oldSize, newSize, flags := a[0], a[1], a[2], a[3]
	if addr%memory.PageSize != 0 || newSize == 0 || oldSize > ^uint64(0)-(memory.PageSize-1) || newSize > ^uint64(0)-(memory.PageSize-1) || flags & ^uint64(7) != 0 || flags&2 != 0 && flags&1 == 0 {
		return -EINVAL
	}
	if oldSize == 0 || flags&6 != 0 {
		return -ENOSYS
	}
	oldSize, newSize = pageUp(oldSize), pageUp(newSize)
	if addr > ^uint64(0)-oldSize {
		return -EINVAL
	}
	if c == nil || c.Mem == nil || c.B == nil {
		return -EFAULT
	}
	r, ok := c.Mem.Find(addr)
	if !ok || r.Addr != addr || r.Size != oldSize {
		return -EFAULT
	}
	var backing *privateFileMapping
	if m := c.fileBacking(addr); m != nil {
		if r.Desc != "mmap" || m.addr != addr || m.end != addr+oldSize || m.file == nil {
			return -ENOSYS
		}
		// Copy metadata: appending destination/tail entries may reallocate the
		// backing slice, and rollback may replace it entirely.
		copy := *m
		backing = &copy
		if backing.offset > ^uint64(0)-newSize {
			return -75 // EOVERFLOW, before any mapping/content changes
		}
	} else if r.Desc != "mmap-anonymous" {
		return -ENOSYS
	}
	if newSize == oldSize {
		return int64(addr)
	}
	if newSize < oldSize {
		if err := c.B.MemUnmap(addr+newSize, oldSize-newSize); err != nil {
			return -12
		}
		c.Mem.Munmap(addr+newSize, oldSize-newSize)
		c.unmapFileBacking(addr+newSize, oldSize-newSize)
		return int64(addr)
	}
	// Account only the growth; the old mapping remains charged.
	if newSize > oldSize && !c.addressSpaceAllows(newSize-oldSize, 0, 0) {
		return -12
	}
	// Attempt in-place growth without touching the source mapping.
	if addr <= ^uint64(0)-newSize {
		tail, extra := addr+oldSize, newSize-oldSize
		if err := c.Mem.Map(tail, extra, r.Prot, r.Desc); err == nil {
			if err := c.B.MemMap(tail, extra, r.Prot); err != nil {
				c.Mem.Munmap(tail, extra)
				return -12
			}
			if backing != nil {
				c.fileMappings = append(c.fileMappings, privateFileMapping{addr: tail, end: tail + extra, offset: backing.offset + oldSize, file: backing.file})
				if err := c.fillPrivateFileRange(tail, extra, backing.offset+oldSize, backing.file); err != nil {
					c.rollbackRemapRange(tail, extra)
					return -EFAULT
				}
				c.unmapFileBacking(addr, newSize)
				backing.end = addr + newSize
				c.fileMappings = append(c.fileMappings, *backing)
			}
			// Merge the ledger to permit another complete-region remap.
			c.Mem.Munmap(addr, newSize)
			_ = c.Mem.Map(addr, newSize, r.Prot, r.Desc)
			return int64(addr)
		}
	}
	if flags&1 == 0 {
		return -12
	}
	dst, err := c.Mem.MmapChecked(newSize, r.Prot, r.Desc)
	if err != nil {
		return -12
	}
	if err := c.B.MemMap(dst, newSize, r.Prot); err != nil {
		c.Mem.Munmap(dst, newSize)
		return -12
	}
	if backing != nil {
		c.fileMappings = append(c.fileMappings, privateFileMapping{addr: dst, end: dst + newSize, offset: backing.offset, file: backing.file})
	}
	rollback := func() { c.rollbackRemapRange(dst, newSize) }
	// Page-sized copies bound temporary host memory independently of guest sizes.
	for off := uint64(0); off < oldSize; off += memory.PageSize {
		data, err := c.B.MemRead(addr+off, memory.PageSize)
		if err != nil || len(data) != memory.PageSize {
			rollback()
			return -EFAULT
		}
		if err := c.B.MemWrite(dst+off, data); err != nil {
			rollback()
			return -EFAULT
		}
	}
	if backing != nil {
		if err := c.fillPrivateFileRange(dst+oldSize, newSize-oldSize, backing.offset+oldSize, backing.file); err != nil {
			rollback()
			return -EFAULT
		}
	}
	if err := c.B.MemUnmap(addr, oldSize); err != nil {
		rollback()
		return -12
	}
	c.Mem.Munmap(addr, oldSize)
	c.unmapFileBacking(addr, oldSize)
	return int64(dst)
}
