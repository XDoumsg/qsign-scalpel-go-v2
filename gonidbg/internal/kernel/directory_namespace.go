package kernel

import (
	"path"
	"sort"
	"strings"
	"syscall"

	"github.com/sisi0318/gonidbg/internal/vfs"
)

// A directory shares the inode namespace with regular files. Tombstones hide
// resolver paths, including descendants of removed or relocated directories.
func (c *Context) namespaceParentError(name string) int64 {
	for p := path.Dir(name); p != "."; p = path.Dir(p) {
		if f, known := c.fileObjects[p]; known {
			if f == nil || f.deleted {
				return -ENOENT
			}
			if !f.dir {
				return -20
			}
		}
		if p == "/" {
			break
		}
	}
	return 0
}

func (c *Context) detachedDirectoryParent(name string) bool {
	for p := path.Dir(name); p != "."; p = path.Dir(p) {
		if f := c.fileObjects[p]; f != nil && f.dir && f.relocated && p != "/" {
			return true
		}
		if p == "/" {
			break
		}
	}
	return false
}

func (c *Context) directory(name string) (*fileObject, error) {
	name = path.Clean(name)
	if e := c.namespaceParentError(name); e != 0 {
		return nil, syscall.Errno(-e)
	}
	if f, known := c.fileObjects[name]; known {
		if f == nil {
			return nil, syscall.Errno(ENOENT)
		}
		if f.dir {
			return f, nil
		}
		return nil, nil
	}
	if c.detachedDirectoryParent(name) {
		return nil, syscall.Errno(ENOENT)
	}
	if c.dirs[name] || name == "/" {
		f := c.newFileObject(name, nil)
		f.dir, f.relocated = true, name != "/"
		return f, nil
	}
	if c.VFS != nil {
		_, ok, err := c.VFS.ReadDir(name)
		if err != nil {
			return nil, err
		}
		if ok {
			f := c.newFileObject(name, nil)
			f.dir = true
			return f, nil
		}
	}
	return nil, nil
}

func (c *Context) directoryEntries(f *fileObject) ([]vfs.DirEntry, error) {
	if f.deleted {
		return nil, syscall.Errno(ENOENT)
	}
	entries := map[string]vfs.DirEntry{}
	if !f.relocated && c.VFS != nil {
		base, _, err := c.VFS.ReadDir(f.path)
		if err != nil {
			return nil, err
		}
		for _, e := range base {
			if e.Name != "." && e.Name != ".." && e.Name != "" && path.Base(e.Name) == e.Name {
				entries[e.Name] = e
			}
		}
	}
	for name := range c.wstore() {
		if path.Dir(name) == f.path {
			entries[path.Base(name)] = vfs.DirEntry{Name: path.Base(name)}
		}
	}
	for name, object := range c.fileObjects {
		if name == f.path || path.Dir(name) != f.path {
			continue
		}
		base := path.Base(name)
		if object == nil || object.deleted {
			delete(entries, base)
		} else {
			entries[base] = vfs.DirEntry{Name: base, Dir: object.dir}
		}
	}
	out := make([]vfs.DirEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (c *Context) requireDirectory(name string) int64 {
	f, err := c.directory(name)
	if err != nil {
		return -int64(errnoFromError(err, ENOENT))
	}
	if f != nil {
		return 0
	}
	if _, _, err := c.resolveFile(name); err == nil {
		return -20
	} else {
		return -int64(errnoFromError(err, ENOENT))
	}
}

// Materialize before mutation so a resolver error never leaves a partial move.
func (c *Context) collectDirectory(f *fileObject, objects map[string]*fileObject) error {
	objects[f.path] = f
	entries, err := c.directoryEntries(f)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := path.Join(f.path, e.Name)
		if e.Dir {
			child, err := c.directory(name)
			if err != nil {
				return err
			}
			if child == nil {
				child = c.newFileObject(name, nil)
				child.dir = true
			}
			if err := c.collectDirectory(child, objects); err != nil {
				return err
			}
		} else {
			child, _, err := c.resolveFile(name)
			if err != nil {
				return err
			}
			objects[name] = child
		}
	}
	return nil
}

func (c *Context) renameDirectory(source *fileObject, newName string) int64 {
	oldName := source.path
	if oldName == newName {
		return 0
	}
	if oldName == "/" || newName == "/" {
		return -16
	} // EBUSY
	if strings.HasPrefix(newName, oldName+"/") {
		return -EINVAL
	}
	if e := c.requireDirectory(path.Dir(newName)); e != 0 {
		return e
	}
	dest, err := c.directory(newName)
	if err != nil && errnoFromError(err, ENOENT) != ENOENT {
		return -int64(errnoFromError(err, ENOENT))
	}
	if dest != nil {
		entries, err := c.directoryEntries(dest)
		if err != nil {
			return -int64(errnoFromError(err, ENOENT))
		}
		if len(entries) != 0 {
			return -39
		} // ENOTEMPTY
	} else if _, _, err := c.resolveFile(newName); err == nil {
		return -20 // ENOTDIR
	} else if errnoFromError(err, ENOENT) != ENOENT {
		return -int64(errnoFromError(err, ENOENT))
	}
	objects := map[string]*fileObject{}
	if err := c.collectDirectory(source, objects); err != nil {
		return -int64(errnoFromError(err, ENOENT))
	}
	if dest != nil {
		dest.deleted = true
	}
	for name := range objects {
		c.fileObjects[name] = nil
		delete(c.wstore(), name)
		delete(c.dirs, name)
	}
	// Old tombstones beneath the destination must not shadow a moved child.
	for name := range c.fileObjects {
		if strings.HasPrefix(name, newName+"/") {
			delete(c.fileObjects, name)
		}
	}
	for name, object := range objects {
		target := newName + strings.TrimPrefix(name, oldName)
		object.path, object.relocated = target, true
		c.fileObjects[target] = object
		if object.dir {
			if c.dirs != nil {
				c.dirs[target] = true
			}
		} else if object.overlay {
			c.wstore()[target] = object.data
		}
	}
	return 0
}
