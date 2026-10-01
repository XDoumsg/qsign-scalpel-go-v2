package kernel

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
	"testing"
)

func TestFileIdentityRenameUnlinkRecreate(t *testing.T) {
	b := newTestBackend()
	fs := vfs.New("", 1, 1, "test")
	fs.SetFallback(func(p string) ([]byte, bool, error) { return []byte("original"), p == "/data/a" || p == "/data/b", nil })
	c := &Context{B: b, Mem: memory.NewSpace(), VFS: fs}
	writeCString(t, b, 0x1000, "/data/a")
	writeCString(t, b, 0x2000, "/data/b")
	open := func(p, flags uint64) uint64 {
		t.Helper()
		fd := sysOpenat(c, [6]uint64{^uint64(99), p, flags})
		if fd < 0 {
			t.Fatal(fd)
		}
		return uint64(fd)
	}
	stat := func(fd uint64) (uint64, uint32) {
		t.Helper()
		if r := sysFstat(c, [6]uint64{fd, 0x3000}); r != 0 {
			t.Fatal(r)
		}
		d, _ := b.MemRead(0x3000, 128)
		return binary.LittleEndian.Uint64(d[8:]), binary.LittleEndian.Uint32(d[20:])
	}
	fd, reader, target := open(0x1000, oRDWR), open(0x1000, 0), open(0x2000, 0)
	inode, _ := stat(fd)
	targetInode, _ := stat(target)
	if other, _ := stat(reader); inode == 0 || inode != other || inode == targetInode {
		t.Fatal("inode sharing")
	}
	mapping := sysMmap(c, [6]uint64{0, 4096, 3, mapPrivate, fd})
	if mapping < 0 {
		t.Fatal(mapping)
	}
	targetMap := sysMmap(c, [6]uint64{0, 4096, 3, mapPrivate, target})
	if targetMap < 0 {
		t.Fatal(targetMap)
	}
	if r := sysRenameat(c, [6]uint64{^uint64(99), 0x1000, ^uint64(99), 0x2000}); r != 0 {
		t.Fatal(r)
	}
	if r := sysNewfstatat(c, [6]uint64{^uint64(99), 0x1000, 0x3000}); r != -ENOENT {
		t.Fatal("old path", r)
	}
	if r := sysStatx(c, [6]uint64{^uint64(99), 0x2000, 0, 0x7ff, 0x3000}); r != 0 {
		t.Fatal(r)
	}
	st, _ := b.MemRead(0x3000, 128)
	if binary.LittleEndian.Uint64(st[32:]) != inode {
		t.Fatal("statx inode")
	}
	if p, _, ino, deleted, ok := c.FileMappingIdentityAt(uint64(mapping)); !ok || p != "/data/b" || ino != inode || deleted {
		t.Fatalf("renamed mapping %s %d %v", p, ino, deleted)
	}
	if _, _, ino, deleted, ok := c.FileMappingIdentityAt(uint64(targetMap)); !ok || ino != targetInode || !deleted {
		t.Fatal("replacement identity")
	}
	if _, links := stat(target); links != 0 {
		t.Fatal("replacement nlink", links)
	}
	if r := sysUnlinkat(c, [6]uint64{^uint64(99), 0x2000}); r != 0 {
		t.Fatal(r)
	}
	if _, links := stat(fd); links != 0 {
		t.Fatal("unlink nlink", links)
	}
	if r := sysFaccessat(c, [6]uint64{^uint64(99), 0x2000}); r != -ENOENT {
		t.Fatal("resurrected path", r)
	}
	fresh := open(0x2000, oRDWR|oCREAT)
	if ino, _ := stat(fresh); ino == inode || ino == targetInode {
		t.Fatal("reused inode")
	}
	c.Mem.Map(0x4000, 4096, 3, "write-buffer")
	b.MemWrite(0x4000, []byte("kept"))
	if r := sysWrite(c, [6]uint64{fd, 0x4000, 4}); r != 4 {
		t.Fatal(r)
	}
	if string(c.fileData(c.fdTable()[int32(reader)])) != "keptinal" {
		t.Fatal("reader lost shared contents")
	}
	if len(c.fileData(c.fdTable()[int32(fresh)])) != 0 {
		t.Fatal("old fd altered replacement")
	}
	sysClose(c, [6]uint64{fd})
	sysClose(c, [6]uint64{reader})
	b.MemWrite(uint64(mapping), []byte("DIRT"))
	if r := sysMadvise(c, [6]uint64{uint64(mapping), 4096, 4}); r != 0 {
		t.Fatal(r)
	}
	data, _ := b.MemRead(uint64(mapping), 4)
	if string(data) != "kept" {
		t.Fatalf("mapping lost object %s", data)
	}
	if _, _, ino, deleted, ok := c.FileMappingIdentityAt(uint64(mapping)); !ok || ino != inode || !deleted {
		t.Fatal("deleted mapping identity")
	}
}

func TestFileIdentityDynamicOpenSnapshot(t *testing.T) {
	b := newTestBackend()
	fs := vfs.New("", 1, 1, "test")
	value := "first"
	fs.SetMapsGenerator(func() string { return value })
	c := &Context{B: b, VFS: fs}
	writeCString(t, b, 0x1000, "/proc/self/maps")
	first := sysOpenat(c, [6]uint64{^uint64(99), 0x1000})
	value = "second"
	second := sysOpenat(c, [6]uint64{^uint64(99), 0x1000})
	f, g := c.fdTable()[int32(first)], c.fdTable()[int32(second)]
	if f.object != g.object || string(c.fileData(f)) != "first" || string(c.fileData(g)) != "second" {
		t.Fatal("dynamic snapshots or identity changed")
	}
}
