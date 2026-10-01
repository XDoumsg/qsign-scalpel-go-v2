package kernel

import "github.com/sisi0318/gonidbg/internal/memory"

// fillPrivateFileRange initializes only newly mapped pages. Existing private
// bytes must be copied from guest memory, never reloaded from the file.
// Callers validate offset+size before acquiring a backend mapping.
func (c *Context) fillPrivateFileRange(addr, size, offset uint64, file *openFile) error {
	data := c.fileData(file)
	for pos := uint64(0); pos < size; pos += memory.PageSize {
		var page [memory.PageSize]byte
		if off := offset + pos; off < uint64(len(data)) {
			copy(page[:], data[off:])
		}
		if err := c.B.MemWrite(addr+pos, page[:]); err != nil {
			return err
		}
	}
	return nil
}

// rollbackRemapRange retains both ledgers if backend cleanup fails. Such a
// range still exists and must remain discoverable for munmap and DONTNEED.
func (c *Context) rollbackRemapRange(addr, size uint64) {
	if c.B.MemUnmap(addr, size) == nil {
		c.Mem.Munmap(addr, size)
		c.unmapFileBacking(addr, size)
	}
}

// Retain the opened file object independently of its descriptor. Partial
// unmapping adjusts offsets so fd closure/reuse cannot change the backing.
type privateFileMapping struct {
	addr, end, offset uint64
	file              *openFile
}

func (c *Context) unmapFileBacking(addr, size uint64) {
	end := addr + size
	var out []privateFileMapping
	for _, m := range c.fileMappings {
		if m.end <= addr || m.addr >= end {
			out = append(out, m)
			continue
		}
		if m.addr < addr {
			head := m
			head.end = addr
			out = append(out, head)
		}
		if m.end > end {
			tail := m
			tail.offset += end - m.addr
			tail.addr = end
			out = append(out, tail)
		}
	}
	c.fileMappings = out
}

// FileMappingAt exposes guest file identity and the offset at addr for proc maps.
// FileMappingIdentityAt exposes inode and deletion state as well.
func (c *Context) FileMappingAt(addr uint64) (path string, offset uint64, ok bool) {
	if c == nil {
		return "", 0, false
	}
	m := c.fileBacking(addr)
	if m == nil {
		return "", 0, false
	}
	delta := addr - m.addr
	if m.offset > ^uint64(0)-delta {
		return "", 0, false
	}
	name := m.file.path
	if m.file.object != nil {
		name = m.file.object.path
	}
	return name, m.offset + delta, true
}

// FileMappingIdentityAt reports stable identity even after close, rename or unlink.
func (c *Context) FileMappingIdentityAt(addr uint64) (name string, offset, inode uint64, deleted, ok bool) {
	name, offset, ok = c.FileMappingAt(addr)
	if !ok {
		return
	}
	if object := c.fileBacking(addr).file.object; object != nil {
		inode, deleted = object.inode, object.deleted
	}
	return
}

func (c *Context) fileBacking(addr uint64) *privateFileMapping {
	for i := range c.fileMappings {
		m := &c.fileMappings[i]
		if addr >= m.addr && addr < m.end {
			return m
		}
	}
	return nil
}
