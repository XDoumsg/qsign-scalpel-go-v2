package kernel

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestReadvValidatesWholeVectorAndOutput(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, 3, "iov")
	c.Mem.Map(0x2000, 4096, 1, "ro")
	c.Mem.Map(0x3000, 4096, 3, "rw")
	f := &openFile{data: []byte("abcdef")}
	c.fdTable()[3] = f
	var v [32]byte
	binary.LittleEndian.PutUint64(v[:], 0x2000)
	binary.LittleEndian.PutUint64(v[8:], 3)
	binary.LittleEndian.PutUint64(v[16:], 0x3000)
	binary.LittleEndian.PutUint64(v[24:], 3)
	b.MemWrite(0x1000, v[:])
	if got := sysReadv(c, [6]uint64{3, 0x1000, 2}); got != -EFAULT || f.pos != 0 {
		t.Fatalf("got %d pos %d", got, f.pos)
	}
	c.Mem.Protect(0x2000, 4096, 3)
	if got := sysReadv(c, [6]uint64{3, 0x1000, 2}); got != 6 || f.pos != 6 {
		t.Fatal(got)
	}
	if got := sysReadv(c, [6]uint64{3, 0x1000, 1025}); got != -EINVAL {
		t.Fatal(got)
	}
}
