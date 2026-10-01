package kernel

import (
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestBrkRoundedOverflowPreservesHeap(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	end := uint64(BrkBase + 4096)
	if got := sysBrk(c, [6]uint64{end}); got != int64(end) {
		t.Fatal(got)
	}
	if err := b.MemWrite(BrkBase, []byte{0x42}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []uint64{^uint64(0), ^uint64(0) - 4094} {
		if got := sysBrk(c, [6]uint64{want}); got != int64(end) {
			t.Fatalf("overflow brk=%x returned %x", want, got)
		}
		if c.brkCur != end {
			t.Fatal("break changed")
		}
		r, ok := c.Mem.Find(BrkBase)
		if !ok || r.Size != 4096 {
			t.Fatal("heap ledger changed")
		}
		p, err := b.MemRead(BrkBase, 1)
		if err != nil || len(p) != 1 || p[0] != 0x42 {
			t.Fatal("heap content changed")
		}
	}
}
