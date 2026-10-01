package kernel

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
	"testing"
)

func TestDirectoryLifecycle(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, VFS: vfs.New("", 1, 1, "test"), Mem: memory.NewSpace()}
	c.Mem.Map(0x4000, 4096, 3, "getdents-buffer")
	const cwd = ^uint64(99)
	call := func(h Handler, name string, flags uint64) int64 {
		t.Helper()
		writeCString(t, b, 0x1000, name)
		return h(c, [6]uint64{cwd, 0x1000, flags})
	}
	check := func(got, want int64) {
		t.Helper()
		if got != want {
			t.Fatalf("got %d want %d", got, want)
		}
	}
	check(call(sysMkdirat, "/work", 0755), 0)
	check(call(sysMkdirat, "/work", 0755), -EEXIST)
	check(call(sysMkdirat, "/missing/child", 0755), -ENOENT)
	fd := call(sysOpenat, "/work", 0x10000)
	if fd < 0 {
		t.Fatal(fd)
	}
	check(call(sysOpenat, "/work", oRDWR|oCREAT), -21)
	writeCString(t, b, 0x1000, "child")
	check(sysMkdirat(c, [6]uint64{uint64(fd), 0x1000, 0755}), 0)
	check(call(sysUnlinkat, "/work", 0x200), -39)
	check(call(sysUnlinkat, "/work", 0), -21)
	writeCString(t, b, 0x1000, "/work")
	writeCString(t, b, 0x2000, "/moved")
	check(sysFstat(c, [6]uint64{uint64(fd), 0x3000}), 0)
	before, _ := b.MemRead(0x3000, 128)
	ino := binary.LittleEndian.Uint64(before[8:])
	check(sysRenameat(c, [6]uint64{cwd, 0x1000, cwd, 0x2000}), 0)
	check(call(sysOpenat, "/work", 0), -ENOENT)
	writeCString(t, b, 0x1000, "/moved")
	check(sysNewfstatat(c, [6]uint64{cwd, 0x1000, 0x3000}), 0)
	st, _ := b.MemRead(0x3000, 128)
	if ino == 0 || binary.LittleEndian.Uint64(st[8:]) != ino {
		t.Fatal("directory identity changed")
	}
	check(sysStatx(c, [6]uint64{cwd, 0x1000, 0, 0x7ff, 0x3000}), 0)
	st, _ = b.MemRead(0x3000, 256)
	if binary.LittleEndian.Uint64(st[32:]) != ino {
		t.Fatal("statx identity")
	}
	writeCString(t, b, 0x1000, "file")
	child := sysOpenat(c, [6]uint64{uint64(fd), 0x1000, oCREAT | oRDWR})
	if child < 0 {
		t.Fatal(child)
	}
	if c.fdTable()[int32(child)].object.path != "/moved/file" {
		t.Fatal("dirfd did not follow rename")
	}
	n := sysGetdents64(c, [6]uint64{uint64(fd), 0x4000, 4096})
	if n <= 0 {
		t.Fatal(n)
	}
	data, _ := b.MemRead(0x4000, uint64(n))
	entries := map[string]byte{}
	for len(data) >= 19 {
		size := int(binary.LittleEndian.Uint16(data[16:]))
		name := data[19:size]
		for i, x := range name {
			if x == 0 {
				name = name[:i]
				break
			}
		}
		entries[string(name)] = data[18]
		data = data[size:]
	}
	if entries["child"] != 4 || entries["file"] != 8 {
		t.Fatal(entries)
	}
	check(call(sysUnlinkat, "/moved/file", 0x200), -20)
	check(call(sysUnlinkat, "/moved/file", 0), 0)
	check(call(sysUnlinkat, "/moved/child", 0x200), 0)
	check(call(sysUnlinkat, "/moved", 0x200), 0)
	check(call(sysFaccessat, "/moved", 0), -ENOENT)
	check(sysFstat(c, [6]uint64{uint64(fd), 0x3000}), 0)
	st, _ = b.MemRead(0x3000, 128)
	if binary.LittleEndian.Uint32(st[20:]) != 0 {
		t.Fatal("removed fd nlink")
	}
	check(call(sysMkdirat, "/moved", 0755), 0)
	check(call(sysMkdirat, "/moved/child", 0755), 0)
}

func TestDirectoryResolverRenameAndReplacement(t *testing.T) {
	b := newTestBackend()
	fs := vfs.New("", 1, 1, "test")
	fs.SetReadDir(func(p string) ([]vfs.DirEntry, bool, error) {
		switch p {
		case "/src":
			return []vfs.DirEntry{{Name: "nested", Dir: true}}, true, nil
		case "/src/nested":
			return []vfs.DirEntry{{Name: "data"}}, true, nil
		case "/dest":
			return nil, true, nil
		}
		return nil, false, nil
	})
	fs.SetFallback(func(p string) ([]byte, bool, error) { return []byte("kept"), p == "/src/nested/data", nil })
	c := &Context{B: b, VFS: fs}
	const cwd = ^uint64(99)
	writeCString(t, b, 0x1000, "/src")
	writeCString(t, b, 0x2000, "/dest")
	fd := sysOpenat(c, [6]uint64{cwd, 0x2000})
	if fd < 0 {
		t.Fatal(fd)
	}
	if r := sysRenameat(c, [6]uint64{cwd, 0x1000, cwd, 0x2000}); r != 0 {
		t.Fatal(r)
	}
	if !c.fdTable()[int32(fd)].object.deleted {
		t.Fatal("destination fd not detached")
	}
	writeCString(t, b, 0x1000, "/src/nested/data")
	if r := sysOpenat(c, [6]uint64{cwd, 0x1000}); r != -ENOENT {
		t.Fatal("old resolver child reappeared", r)
	}
	writeCString(t, b, 0x1000, "/dest/nested/data")
	fd = sysOpenat(c, [6]uint64{cwd, 0x1000})
	if fd < 0 {
		t.Fatal(fd)
	}
	if string(c.fileData(c.fdTable()[int32(fd)])) != "kept" {
		t.Fatal("lost moved content")
	}
	writeCString(t, b, 0x1000, "/dest")
	writeCString(t, b, 0x2000, "/dest/nested/loop")
	if r := sysRenameat(c, [6]uint64{cwd, 0x1000, cwd, 0x2000}); r != -EINVAL {
		t.Fatal("cycle", r)
	}
	writeCString(t, b, 0x2000, "/src")
	if r := sysMkdirat(c, [6]uint64{cwd, 0x2000}); r != 0 {
		t.Fatal(r)
	}
	if r := sysRenameat(c, [6]uint64{cwd, 0x2000, cwd, 0x1000}); r != -39 {
		t.Fatal("nonempty replacement", r)
	}
}
