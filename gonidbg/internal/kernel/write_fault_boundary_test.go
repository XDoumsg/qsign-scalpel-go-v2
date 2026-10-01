package kernel

import (
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestWriteInvalidDescriptorAndReadPermission(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, 2, "write-only")
	obj := c.newFileObject("/file", []byte("old"))
	f := &openFile{object: obj, writable: true}
	c.fdTable()[3] = f
	b.MemWrite(0x1000, []byte("new"))
	if got := sysWrite(c, [6]uint64{99, 0x1000, 3}); got != -EBADF {
		t.Fatal(got)
	}
	if got := sysWrite(c, [6]uint64{3, 0x1000, 3}); got != -EFAULT {
		t.Fatal(got)
	}
	if f.pos != 0 || string(obj.data) != "old" {
		t.Fatal("fault mutated file")
	}
	c.Mem.Protect(0x1000, 4096, 3)
	if got := sysWrite(c, [6]uint64{3, 0x1000, 3}); got != 3 || string(obj.data) != "new" {
		t.Fatal(got)
	}
	c.fdTable()[4] = &openFile{data: []byte("readonly")}
	if got := sysWrite(c, [6]uint64{4, 0x1000, 3}); got != -EBADF {
		t.Fatal("read-only fd accepted write", got)
	}
}
