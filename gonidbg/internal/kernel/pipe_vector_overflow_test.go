package kernel

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestPipeVectorTotalLengthOverflow(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, 3, "iov")
	var v [32]byte
	binary.LittleEndian.PutUint64(v[8:], ^uint64(0))
	binary.LittleEndian.PutUint64(v[24:], ^uint64(0))
	b.MemWrite(0x1000, v[:])
	f := &openFile{pipeRead: true, pipe: &pipePair{data: []byte("x")}}
	if got := c.readPipeVector(f, 0x1000, 2); got != -EINVAL {
		t.Fatal(got)
	}
	if len(f.pipe.data) != 1 {
		t.Fatal("overflow consumed pipe")
	}
}
