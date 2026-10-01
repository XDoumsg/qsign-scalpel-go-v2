package kernel

import (
	"errors"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

type protectBackend struct {
	*testBackend
	fail  bool
	calls int
}

func (b *protectBackend) MemProtect(uint64, uint64, int) error {
	b.calls++
	if b.fail {
		return errors.New("protect failed")
	}
	return nil
}

func TestMprotectValidationAndCommit(t *testing.T) {
	b := &protectBackend{testBackend: newTestBackend()}
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 0x3000, emu.ProtRead|emu.ProtWrite, "mmap")
	for _, tc := range []struct {
		a    [6]uint64
		want int64
	}{
		{[6]uint64{0x1001, 4096, 1}, -EINVAL},
		{[6]uint64{0x1000, 4096, 8}, -EINVAL},
		{[6]uint64{0x1000, 0, 1}, 0},
		{[6]uint64{0x1000, ^uint64(0), 1}, -12},
		{[6]uint64{0x3000, 8192, 1}, -12},
	} {
		if got := sysMprotect(c, tc.a); got != tc.want {
			t.Fatalf("%x got %d want %d", tc.a, got, tc.want)
		}
	}
	if b.calls != 0 {
		t.Fatal("invalid request reached backend")
	}
	b.fail = true
	if got := sysMprotect(c, [6]uint64{0x2000, 1, 1}); got != -EPERM {
		t.Fatal(got)
	}
	if r, _ := c.Mem.Find(0x2000); r.Prot != 3 {
		t.Fatal("failed backend mutated bookkeeping")
	}
	b.fail = false
	if got := sysMprotect(c, [6]uint64{0x2000, 1, 1}); got != 0 {
		t.Fatal(got)
	}
	for addr, want := range map[uint64]int{0x1000: 3, 0x2000: 1, 0x3000: 3} {
		if r, _ := c.Mem.Find(addr); r.Prot != want {
			t.Fatalf("%x prot=%d", addr, r.Prot)
		}
	}
}
