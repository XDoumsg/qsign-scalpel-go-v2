package kernel

import (
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestMincoreResidencyAndHoles(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	for _, r := range []memory.Region{{Addr: 0x1000, Size: 0x3000, Prot: 0}, {Addr: 0x9000, Size: 0x1000, Prot: emu.ProtWrite}} {
		if err := c.Mem.Map(r.Addr, r.Size, r.Prot, ""); err != nil {
			t.Fatal(err)
		}
	}
	b.MemWrite(0x9000, []byte{9, 9, 9, 9})
	if got := table[SYS_mincore](c, [6]uint64{0x1000, 4097, 0x9000}); got != 0 {
		t.Fatal(got)
	}
	v, _ := b.MemRead(0x9000, 4)
	if v[0] != 1 || v[1] != 1 || v[2] != 9 {
		t.Fatalf("vec=%v", v)
	}
	c.Mem.Munmap(0x2000, 4096)
	if got := sysMincore(c, [6]uint64{0x1000, 8192, 0x9000}); got != -12 {
		t.Fatalf("hole=%d", got)
	}
}

func TestMincoreInvalidArguments(t *testing.T) {
	c := &Context{B: newTestBackend(), Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, emu.ProtRead, "")
	for _, tc := range []struct {
		args [6]uint64
		want int64
	}{
		{[6]uint64{0x1001, 1, 0}, -EINVAL},
		{[6]uint64{0x1000, 0, 0}, 0},
		{[6]uint64{0x1000, ^uint64(0), 0}, -12},
		{[6]uint64{0xfffffffffffff000, 8192, 0}, -12},
		{[6]uint64{0x1000, 1, 0}, -EFAULT},
		{[6]uint64{0x1000, 1, 0x1000}, -EFAULT},
	} {
		if got := sysMincore(c, tc.args); got != tc.want {
			t.Fatalf("%x got %d want %d", tc.args, got, tc.want)
		}
	}
}

func TestBrkTracksMapping(t *testing.T) {
	c := &Context{B: newTestBackend(), Mem: memory.NewSpace()}
	if got := sysBrk(c, [6]uint64{BrkBase + 4097}); got != BrkBase+4097 {
		t.Fatal(got)
	}
	if !mappedRange(c, BrkBase, 8192, emu.ProtWrite) {
		t.Fatal("heap not tracked")
	}
	sysBrk(c, [6]uint64{BrkBase + 1})
	if mappedRange(c, BrkBase+4096, 1, 0) {
		t.Fatal("heap shrink not tracked")
	}
}
