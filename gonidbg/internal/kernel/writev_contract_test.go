package kernel

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestWritevPartialFaultAndLargeVector(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, 3, "iov")
	c.Mem.Map(0x10000, 65536, 3, "data")
	f := &openFile{writable: true, object: c.newFileObject("/out", nil)}
	c.fdTable()[3] = f
	var v [32]byte
	binary.LittleEndian.PutUint64(v[:], 0x10000)
	binary.LittleEndian.PutUint64(v[8:], 65536)
	binary.LittleEndian.PutUint64(v[16:], 0x900000)
	binary.LittleEndian.PutUint64(v[24:], 1)
	b.MemWrite(0x1000, v[:])
	if got := sysWritev(c, [6]uint64{3, 0x1000, 2}); got != 65536 {
		t.Fatal(got)
	}
	if f.pos != 65536 || len(f.object.data) != 65536 {
		t.Fatal("large vector skipped")
	}
	if got := sysWritev(c, [6]uint64{3, 0x1010, 1}); got != -EFAULT {
		t.Fatal(got)
	}
	if got := sysWritev(c, [6]uint64{99, 0, 0}); got != -EBADF {
		t.Fatal(got)
	}
	if got := sysWritev(c, [6]uint64{3, 0, 1025}); got != -EINVAL {
		t.Fatal(got)
	}
}
