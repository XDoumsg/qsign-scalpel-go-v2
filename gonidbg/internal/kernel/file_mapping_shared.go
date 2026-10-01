package kernel

import (
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
)

// Shared mapping support.
//
// A MAP_SHARED mapping must observe the same bytes as every other mapping of the
// same file region, and changes must reach the file. Both properties rule out the
// eager private copy the other paths use, so shared mappings are backed by an
// emu.SharedBuffer: one host buffer per shared object, aliased into each guest
// range that maps it. Writes through any mapping therefore land in the buffer,
// and the buffer is flushed back to the file when the last mapping goes away.
//
// The backend must support aliasing to honor MAP_SHARED. If it does not, the
// mapping is refused; substituting a private copy would silently break sharing.

// sharedObject is one shared backing for a (file, offset, length) region.
type sharedObject struct {
	file   *openFile
	offset uint64
	size   uint64
	buf    emu.SharedBuffer
	// maps records the guest ranges currently aliased onto this object.
	maps []sharedMapping
	// pending counts writable mappings that may have modified the buffer since
	// the last flush. It is not cleared by flushing, because guest writes go
	// straight into the shared buffer where the kernel cannot see them: a live
	// writable mapping may write again at any moment, so the object must stay
	// flushable until no writable mapping remains.
	pending int
}

// sharedMapping is one guest range aliased onto a sharedObject, together with
// the object offset it starts at (a mapping may cover a sub-range of the object
// when the guest maps the same file region at a different offset).
type sharedMapping struct {
	addr    uint64
	size    uint64
	bufOff  uint64
	writable bool
}

// sharedFor finds an existing shared object covering file[offset,offset+size),
// reusing it so a second mapping of the same region genuinely shares memory.
func (c *Context) sharedFor(file *openFile, offset, size uint64) *sharedObject {
	for _, o := range c.sharedObjects {
		if o.file != file {
			continue
		}
		// A contained request can reuse this object at an inner offset.
		if offset >= o.offset && offset+size <= o.offset+o.size {
			return o
		}
	}
	return nil
}

// newSharedObject creates a shared backing for file[offset,offset+size) and
// seeds it from the file contents.
func (c *Context) newSharedObject(file *openFile, offset, size uint64) (*sharedObject, error) {
	buf, err := emu.NewSharedBuffer(c.B, size)
	if err != nil {
		return nil, err
	}
	data := c.fileData(file)
	for pos := uint64(0); pos < size; pos += memory.PageSize {
		end := pos + memory.PageSize
		if end > size {
			end = size
		}
		page := make([]byte, end-pos)
		if off := offset + pos; off < uint64(len(data)) {
			n := copy(page, data[off:])
			_ = n
		}
		if err := buf.Write(pos, page); err != nil {
			return nil, err
		}
	}
	o := &sharedObject{file: file, offset: offset, size: size, buf: buf}
	c.sharedObjects = append(c.sharedObjects, o)
	return o, nil
}

// flush writes a dirty shared object back to the file and clears the dirty bit.
// Failing to flush must be reported: silently dropping guest writes would make a
// successful msync/munmap look like it persisted data it did not.
func (c *Context) flushShared(o *sharedObject) error {
	if o == nil || o.pending == 0 {
		return nil
	}
	buf := make([]byte, o.size)
	if err := o.buf.Read(0, buf); err != nil {
		return err
	}
	// Splice into the file's current contents so bytes outside this mapping are
	// preserved, then publish through the normal write path so later reads of the
	// file observe the shared writes.
	cur := c.fileData(o.file)
	out := make([]byte, 0, uint64(len(cur))+o.size)
	if o.offset > uint64(len(cur)) {
		out = append(out, cur...)
		out = append(out, make([]byte, o.offset-uint64(len(cur)))...)
	} else {
		out = append(out, cur[:o.offset]...)
	}
	out = append(out, buf...)
	if end := o.offset + o.size; end < uint64(len(cur)) {
		out = append(out, cur[end:]...)
	}
	// Publish to both the live file object and the writable overlay, whichever
	// the readers of this file consult. fileData prefers object.data, so update
	// that too rather than only the overlay map, or later reads would still see
	// the pre-flush bytes.
	if o.file.object != nil {
		o.file.object.data = out
		o.file.object.overlay = true
	}
	// Keep the open file's own snapshot in step too: fileData returns f.data when
	// there is no live object and the file is not writable, so updating only the
	// overlay would leave that reader seeing pre-flush bytes.
	o.file.data = out
	c.replaceFileData(o.file, out)
	return nil
}

// unmapShared detaches addr..addr+size from its shared object, flushing when the
// last mapping of that object goes away. It reports whether any shared mapping
// covered the range, so the caller knows the private-mapping path is not needed.
func (c *Context) unmapShared(addr, size uint64) (handled bool, err error) {
	end := addr + size
	var keepObjects []*sharedObject
	for _, o := range c.sharedObjects {
		var keepMaps []sharedMapping
		var dropped []sharedMapping
		for _, m := range o.maps {
			if m.addr+m.size <= addr || m.addr >= end {
				keepMaps = append(keepMaps, m)
				continue
			}
			handled = true
			dropped = append(dropped, m)
			// A partly-unmapped mapping keeps its remaining part recorded, with
			// the buffer offset advanced so a later flush stays aligned.
			if m.addr < addr {
				keepMaps = append(keepMaps, sharedMapping{
					addr: m.addr, size: addr - m.addr, bufOff: m.bufOff, writable: m.writable,
				})
			}
			if m.addr+m.size > end {
				shift := end - m.addr
				keepMaps = append(keepMaps, sharedMapping{
					addr: end, size: m.addr + m.size - end,
					bufOff: m.bufOff + shift, writable: m.writable,
				})
			}
		}
		o.maps = keepMaps
		// Flush while the object still counts as flushable: retiring the writable
		// claims first would make flushShared skip the very write-back this unmap
		// is supposed to perform, silently dropping the guest's data.
		if len(o.maps) == 0 {
			if e := c.flushShared(o); e != nil && err == nil {
				err = e
			}
			o.pending = 0
			continue
		}
		// Some mapping survives, so only the dropped writable ones retire their
		// claim; the survivors keep the object flushable.
		for _, m := range dropped {
			if m.writable && o.pending > 0 {
				o.pending--
			}
		}
		keepObjects = append(keepObjects, o)
	}
	c.sharedObjects = keepObjects
	return handled, err
}

// sharedObjectContaining returns the shared object covering addr, used by the
// fault and mprotect paths to keep the buffer in step with guest writes.
func (c *Context) sharedObjectContaining(addr uint64) *sharedObject {
	for _, o := range c.sharedObjects {
		for _, m := range o.maps {
			if addr >= m.addr && addr < m.addr+m.size {
				return o
			}
		}
	}
	return nil
}

// sysMsync flushes shared mappings of addr..addr+size back to their files.
//
// msync exists so a caller can force shared writes to storage before unmapping.
// MS_SYNC (4) also waits for the write; MS_ASYNC (1) only schedules it. Nothing
// here is deferred, so both are satisfied by flushing immediately. MS_INVALIDATE
// (2) asks for other mappings to be re-read from the file, which would discard
// live guest writes in this model; that is refused rather than silently ignored,
// because pretending to honor it would lose data.
func sysMsync(c *Context, a [6]uint64) int64 {
	addr, length, flags := a[0], a[1], a[2]
	if addr%memory.PageSize != 0 {
		return -EINVAL
	}
	if flags&^uint64(7) != 0 {
		return -EINVAL
	}
	if flags&2 != 0 { // MS_INVALIDATE
		return -EINVAL
	}
	if length == 0 {
		return 0
	}
	if length > ^uint64(0)-(memory.PageSize-1) {
		return -EINVAL
	}
	length = pageUp(length)
	if addr+length < addr {
		return -EINVAL
	}
	end := addr + length
	// Flush every shared object that has a mapping in range. A range with no
	// shared mapping is a no-op, matching Linux, which only requires the address
	// to be page aligned.
	for _, o := range c.sharedObjects {
		for _, m := range o.maps {
			if m.addr+m.size <= addr || m.addr >= end {
				continue
			}
			if err := c.flushShared(o); err != nil {
				return -5 // EIO
			}
			break
		}
	}
	return 0
}
