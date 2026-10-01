package kernel

import (
	"fmt"
	"path"
	"strings"
	"syscall"
)

// fileObject is a regular inode, independent of open descriptions and names.
// A nil namespace entry is a tombstone hiding a removed resolver/asset path.
// Context syscalls run serially on the emulation thread.
type fileObject struct {
	path      string
	dir       bool
	inode     uint64
	data      []byte
	deleted   bool
	overlay   bool
	relocated bool
}

// FileIdentity retains a guest inode independently of subsequent path lookups.
// It carries no host pathname and does not register mmap content/backing.
// Like Context, it is accessed only on the emulation thread.
type FileIdentity struct{ object *fileObject }

// Snapshot reports the current name and deletion state of the retained inode.
func (f *FileIdentity) Snapshot() (name string, inode uint64, deleted bool) {
	if f == nil || f.object == nil {
		return "", 0, false
	}
	return f.object.path, f.object.inode, f.object.deleted
}

// RegisterFileIdentity bridges loader metadata to the regular guest namespace.
// Only explicit absolute, static regular-file paths are eligible. Resolution
// preserves resolver denials and tombstones; registration never publishes host
// bytes or creates a missing guest file. Keep the returned handle for the entire
// mapping lifetime so rename/unlink/recreate cannot retarget an existing image.
func (c *Context) RegisterFileIdentity(guestPath string) (*FileIdentity, error) {
	if c == nil || !path.IsAbs(guestPath) || strings.ContainsAny(guestPath, "\x00\r\n") {
		return nil, fmt.Errorf("invalid guest file identity path")
	}
	name := path.Clean(guestPath)
	if name == "/" || dynamicFile(name) || strings.HasPrefix(name, "/dev/") || (c.VFS != nil && c.VFS.IsDir(name)) {
		return nil, fmt.Errorf("guest identity requires a static regular file")
	}
	f, _, err := c.resolveFile(name)
	if err != nil {
		return nil, err
	}
	return &FileIdentity{object: f}, nil
}

func (c *Context) newFileObject(name string, data []byte) *fileObject {
	if c.fileObjects == nil {
		c.fileObjects = make(map[string]*fileObject)
	}
	c.nextInode++
	f := &fileObject{path: name, inode: c.nextInode, data: append([]byte(nil), data...)}
	c.fileObjects[name] = f
	return f
}

// resolveFile validates resolver denials on every lookup, while retaining inode
// identity. Relocated files belong to the guest namespace, not the old resolver.
func (c *Context) resolveFile(name string) (*fileObject, []byte, error) {
	name = path.Clean(name)
	if e := c.namespaceParentError(name); e != 0 {
		return nil, nil, syscall.Errno(-e)
	}
	f, known := c.fileObjects[name]
	if known && f == nil {
		return nil, nil, fmt.Errorf("file removed")
	}
	if f != nil && f.dir {
		return nil, nil, syscall.Errno(21)
	}
	if !known && c.detachedDirectoryParent(name) {
		return nil, nil, syscall.Errno(ENOENT)
	}
	if f != nil && f.relocated {
		return f, f.data, nil
	}
	var data []byte
	var err error
	if c.VFS != nil {
		data, err = c.VFS.Read(name)
	} else {
		err = fmt.Errorf("no vfs")
	}
	if err != nil {
		if errnoFromError(err, ENOENT) != ENOENT {
			return nil, nil, err
		}
		if f != nil && f.overlay {
			return f, f.data, nil
		}
		if w, ok := c.wstore()[name]; ok {
			data = w
		} else {
			return nil, nil, err
		}
	}
	if f == nil {
		f = c.newFileObject(name, data)
	}
	if w, ok := c.wstore()[name]; ok && !f.overlay {
		f.data = w
		f.overlay = true
	}
	if f.overlay || !dynamicFile(name) {
		data = f.data
	} else {
		f.data = append([]byte(nil), data...)
	}
	return f, data, nil
}

func (c *Context) replaceFileData(f *openFile, data []byte) {
	if f.object != nil {
		f.object.data = data
		f.object.overlay = true
		if !f.object.deleted {
			c.wstore()[f.object.path] = data
		}
	} else {
		c.wstore()[f.path] = data
	}
}

func dynamicFile(name string) bool {
	return strings.HasPrefix(name, "/proc/") || strings.HasPrefix(name, "/sys/")
}

// Resolve absolute paths and directory-relative paths. The current cwd model
// is root, matching getcwd. Directory descriptors follow retained inode names;
// symlink traversal is not modeled.
func (c *Context) filePathAt(dirfd uint64, name string) (string, int64) {
	if name == "" {
		return "", -ENOENT
	}
	if strings.HasPrefix(name, "/") {
		return path.Clean(name), 0
	}
	base := "/"
	if int32(dirfd) != -100 {
		f := c.fdTable()[int32(dirfd)]
		if f == nil {
			return "", -EBADF
		}
		if !f.dir {
			return "", -20
		} // ENOTDIR
		base = f.path
		if f.object != nil {
			if f.object.deleted {
				return "", -ENOENT
			}
			base = f.object.path
		}
	}
	return path.Join(base, name), 0
}
