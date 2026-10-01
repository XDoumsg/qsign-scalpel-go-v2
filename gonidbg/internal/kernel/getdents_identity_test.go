package kernel

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
	"testing"
)

func TestGetdentsRegisteredIdentityAndCookies(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, 3, "output")
	dir := c.newFileObject("/renamed", nil)
	dir.dir = true
	file := c.newFileObject("/renamed/file", nil)
	f := &openFile{path: "/old", object: dir, dir: true}
	data := encodeDirents64([]vfs.DirEntry{{Name: "file"}})
	c.stampDirectoryInodes(f, data)
	off := 0
	for index := 0; off < len(data); index++ {
		n := int(binary.LittleEndian.Uint16(data[off+16:]))
		if binary.LittleEndian.Uint64(data[off+8:]) != uint64(off+n) {
			t.Fatal("cookie does not resume at next record")
		}
		ino := binary.LittleEndian.Uint64(data[off:])
		if index == 0 && ino != dir.inode {
			t.Fatal("dot inode")
		}
		if index == 2 && ino != file.inode {
			t.Fatal("child inode after rename")
		}
		off += n
	}
	c.fdTable()[3] = f
	if got := sysGetdents64(c, [6]uint64{3, 0x1000, 0}); got != -EINVAL || f.pos != 0 {
		t.Fatal("zero buffer consumed directory", got)
	}
}
