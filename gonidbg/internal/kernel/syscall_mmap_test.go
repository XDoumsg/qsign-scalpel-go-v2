package kernel

import (
	"errors"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

type mmapBackend struct {
	*testBackend
	fail bool
	prot int
}

func (b *mmapBackend) MemMap(a, n uint64, p int) error {
	b.prot = p
	if b.fail {
		return errors.New("map failed")
	}
	return b.testBackend.MemMap(a, n, p)
}
func TestPrivateFileMmapOffsetAndPosition(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	data := make([]byte, 4100)
	copy(data[4096:], []byte("ELF!"))
	f := &openFile{data: data, pos: 9}
	c.fdTable()[7] = f
	addr := sysMmap(c, [6]uint64{0, 4096, 1, mapPrivate, 7, 4096})
	if addr < 0 {
		t.Fatal(addr)
	}
	got, err := b.MemRead(uint64(addr), 4)
	if err != nil || string(got) != "ELF!" {
		t.Fatalf("%q %v", got, err)
	}
	if f.pos != 9 {
		t.Fatal("mmap changed file offset")
	}
	if got := sysMmap(c, [6]uint64{0, 4096, 1, mapPrivate, 99, 0}); got != -EBADF {
		t.Fatal(got)
	}
}

func TestMmapValidationRollbackAndProtNone(t *testing.T) {
	b := &mmapBackend{testBackend: newTestBackend()}
	c := &Context{B: b, Mem: memory.NewSpace()}
	for _, a := range [][6]uint64{{0, 0, 0, mapPrivate | 0x20}, {0, 4096, 8, mapPrivate | 0x20}, {1, 4096, 3, mapPrivate | 0x20 | mapFixed}} {
		if got := sysMmap(c, a); got != -EINVAL {
			t.Fatal(got)
		}
	}
	b.fail = true
	if got := sysMmap(c, [6]uint64{0, 4096, 3, mapPrivate | 0x20}); got != -12 {
		t.Fatal(got)
	}
	if len(c.Mem.Regions()) != 0 {
		t.Fatal("failed allocation left mapping")
	}
	b.fail = false
	if got := sysMmap(c, [6]uint64{0x10000, 1, 0, mapPrivate | 0x20 | mapFixed}); got != 0x10000 {
		t.Fatal(got)
	}
	if b.prot != 0 {
		t.Fatal("PROT_NONE promoted", b.prot)
	}
	if r, ok := c.Mem.Find(0x10000); !ok || r.Size != 4096 || r.Prot != 0 {
		t.Fatal(r, ok)
	}
}
