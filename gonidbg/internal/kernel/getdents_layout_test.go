package kernel

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/vfs"
	"testing"
)

func TestDirent64RecordLayout(t *testing.T) {
	for _, name := range []string{"a", "four", "five5", "eight888", "sixteen123456789"} {
		data := encodeDirents64([]vfs.DirEntry{{Name: name}})
		off := 48 // dot and dotdot each fit exactly 24 bytes
		n := int(binary.LittleEndian.Uint16(data[off+16:]))
		want := (19 + len(name) + 1 + 7) &^ 7
		if n != want || len(data) != off+want {
			t.Fatalf("name=%q reclen=%d want=%d", name, n, want)
		}
		if string(data[off+19:off+19+len(name)]) != name || data[off+19+len(name)] != 0 {
			t.Fatal("name or NUL layout")
		}
	}
}
func TestGetdentsResolvesPreviouslyUnopenedChild(t *testing.T) {
	v := vfs.New("", 1, 1, "test")
	v.SetFallback(func(p string) ([]byte, bool, error) { return []byte("content"), p == "/listed/child", nil })
	c := &Context{VFS: v}
	dir := c.newFileObject("/listed", nil)
	dir.dir = true
	data := encodeDirents64([]vfs.DirEntry{{Name: "child"}})
	c.stampDirectoryInodes(&openFile{object: dir, dir: true}, data)
	ino := binary.LittleEndian.Uint64(data[48:])
	obj, _, err := c.resolveFile("/listed/child")
	if err != nil || obj == nil || ino == 0 || ino != obj.inode {
		t.Fatalf("enumeration inode=%d object=%v err=%v", ino, obj, err)
	}
}
