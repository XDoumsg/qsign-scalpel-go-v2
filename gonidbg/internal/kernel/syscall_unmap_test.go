package kernel

import (
	"errors"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

type unmapBackend struct {
	*testBackend
	fail bool
}

func (b *unmapBackend) MemUnmap(a, n uint64) error {
	if b.fail {
		return errors.New("unmap failed")
	}
	return b.testBackend.MemUnmap(a, n)
}
func TestMunmapValidationHolesAndFailure(t *testing.T) {
	b := &unmapBackend{testBackend: newTestBackend()}
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 0x2000, 3, "mmap")
	c.Mem.Map(0x4000, 0x1000, 3, "mmap")
	for _, a := range [][6]uint64{{0x1001, 1}, {0x1000, 0}, {0x1000, ^uint64(0)}, {^uint64(0) - 4095, 4096}} {
		if got := sysMunmap(c, a); got != -EINVAL {
			t.Fatalf("%x => %d", a, got)
		}
	}
	if len(b.unmaps) != 0 {
		t.Fatal("invalid request reached backend")
	}
	b.fail = true
	if got := sysMunmap(c, [6]uint64{0x1000, 4096}); got != -EINVAL {
		t.Fatal(got)
	}
	if _, ok := c.Mem.Find(0x1000); !ok {
		t.Fatal("failed unmap lost mapping")
	}
	b.fail = false
	if got := sysMunmap(c, [6]uint64{0x2000, 0x2001}); got != 0 {
		t.Fatal(got)
	}
	if len(b.unmaps) != 2 {
		t.Fatalf("unmaps=%+v", b.unmaps)
	}
	if _, ok := c.Mem.Find(0x1000); !ok {
		t.Fatal("lost prefix")
	}
	for _, a := range []uint64{0x2000, 0x4000} {
		if _, ok := c.Mem.Find(a); ok {
			t.Fatal("stale mapping")
		}
	}
	if got := sysMunmap(c, [6]uint64{0x3000, 4096}); got != 0 {
		t.Fatal("hole unmap", got)
	}
}
