package kernel

import (
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

type shortPipeVectorBackend struct {
	*testBackend
	reads int
}

func (b *shortPipeVectorBackend) MemRead(a, n uint64) ([]byte, error) {
	b.reads++
	return make([]byte, n-1), nil
}
func TestPipeVectorShortReadAndEmptyVector(t *testing.T) {
	b := &shortPipeVectorBackend{testBackend: newTestBackend()}
	c := &Context{B: b, Mem: memory.NewSpace()}
	if err := c.Mem.Map(0x1000, 4096, 3, "iov"); err != nil {
		t.Fatal(err)
	}
	f := &openFile{pipeRead: true, pipe: &pipePair{data: []byte("abc")}}
	if got := c.readPipeVector(f, 0x1000, 1); got != -EFAULT {
		t.Fatal(got)
	}
	if string(f.pipe.data) != "abc" || f.pos != 0 {
		t.Fatal("short vector consumed data")
	}
	if got := c.readPipeVector(f, ^uint64(0), 0); got != 0 {
		t.Fatal(got)
	}
	if b.reads != 1 {
		t.Fatal("empty vector accessed guest memory")
	}
}
func TestPipeReadRevokedWritePermissionPreservesData(t *testing.T) {
	c := &Context{B: newTestBackend(), Mem: memory.NewSpace()}
	if err := c.Mem.Map(0x1000, 4096, 1, "read-only"); err != nil {
		t.Fatal(err)
	}
	f := &openFile{pipeRead: true, pipe: &pipePair{data: []byte("abc")}}
	if got := readPipeAvailable(c, f, 0x1000, 3, 0); got != -EFAULT {
		t.Fatal(got)
	}
	if string(f.pipe.data) != "abc" || f.pos != 0 {
		t.Fatal("permission failure consumed data")
	}
	if err := c.Mem.Protect(0x1000, 4096, 3); err != nil {
		t.Fatal(err)
	}
	if got := readPipeAvailable(c, f, 0x1000, 3, 0); got != 3 {
		t.Fatal(got)
	}
}
