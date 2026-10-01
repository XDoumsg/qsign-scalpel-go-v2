package kernel

import (
	"encoding/binary"
	"path"
	"strings"
)

// stampDirectoryInodes fills d_ino/d_off after encoding, using the same
// fileObject namespace as stat and open. d_off uses this model's byte cursor for the next record.
//
// Stamping is best-effort identity decoration: it runs on records that have
// already been encoded and are about to be returned. A resolver that cannot
// name an entry (unresolved native-library entries, hostile-probe paths) must
// leave d_ino at 0 rather than abort the enumeration. It must never panic
// out of getdents and take down the caller.
func (c *Context) stampDirectoryInodes(f *openFile, data []byte) {
	defer func() {
		_ = recover()
	}()
	c.stampDirectoryInodesLocked(f, data)
}

func (c *Context) stampDirectoryInodesLocked(f *openFile, data []byte) {
	off := 0
	base := f.path
	if f.object != nil {
		base = f.object.path
	}
	for off+24 <= len(data) {
		reclen := int(binary.LittleEndian.Uint16(data[off+16:]))
		if reclen < 24 || off+reclen > len(data) {
			return
		}
		nameBytes := data[off+19 : off+reclen]
		if i := strings.IndexByte(string(nameBytes), 0); i >= 0 {
			nameBytes = nameBytes[:i]
		}
		name := string(nameBytes)
		obj := c.fileObjects[path.Join(base, name)]
		var ino uint64
		switch name {
		case ".":
			if f.object != nil {
				ino = f.object.inode
			}
		case "..":
			if parent, err := c.directory(path.Dir(base)); err == nil && parent != nil {
				ino = parent.inode
			}
		default:
			if obj == nil && base != "" {
				guestPath := path.Join(base, name)
				obj = c.stampLookup(fileIsDir(data[off+18]), guestPath)
			}
			if obj != nil {
				ino = obj.inode
			}
		}
		binary.LittleEndian.PutUint64(data[off:], ino)
		binary.LittleEndian.PutUint64(data[off+8:], uint64(off+reclen))
		off += reclen
	}
}

// stampLookup resolves one directory entry's identity and reports nil when the
// entry has no resolvable object. A resolver panic is contained here so a
// single unnamed entry cannot abort the whole enumeration.
func (c *Context) stampLookup(isDir bool, guestPath string) (obj *fileObject) {
	defer func() {
		_ = recover()
	}()
	if isDir {
		obj, _ = c.directory(guestPath)
		return obj
	}
	obj, _, _ = c.resolveFile(guestPath)
	return obj
}

func fileIsDir(direntType byte) bool {
	return direntType == 4
}
