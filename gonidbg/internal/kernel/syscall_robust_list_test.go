package kernel

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestRobustListOwnerDeathAndPending(t *testing.T) {
	b := newTestBackend()
	mem := memory.NewSpace()
	_ = mem.Map(0x1000, 0x1000, 3, "robust")
	tid := 11
	c := &Context{B: b, Mem: mem, Pid: 10, CurrentTID: func() int { return tid }}
	put64 := func(a, v uint64) { var w [8]byte; binary.LittleEndian.PutUint64(w[:], v); _ = b.MemWrite(a, w[:]) }
	put32 := func(a uint64, v uint32) {
		var w [4]byte
		binary.LittleEndian.PutUint32(w[:], v)
		_ = b.MemWrite(a, w[:])
	}
	put64(0x1000, 0x1100)
	put64(0x1008, 8)
	put64(0x1010, 0x1200)
	put64(0x1100, 0x1000)
	put32(0x1108, 0x8000000b)
	put32(0x1208, 11)
	if got := sysSetRobustList(c, [6]uint64{0x1000, 16}); got != -EINVAL {
		t.Fatalf("bad len=%d", got)
	}
	if got := sysSetRobustList(c, [6]uint64{0x1000, 24}); got != 0 {
		t.Fatal(got)
	}
	if got := sysGetRobustList(c, [6]uint64{0, 0x1300, 0x1308}); got != 0 {
		t.Fatal(got)
	}
	out, _ := b.MemRead(0x1300, 16)
	if binary.LittleEndian.Uint64(out) != 0x1000 || binary.LittleEndian.Uint64(out[8:]) != 24 {
		t.Fatal("get robust list")
	}
	var wakes []uint64
	c.ReleaseRobustList(11, func(a uint64) { wakes = append(wakes, a) })
	for _, a := range []uint64{0x1108, 0x1208} {
		w, _ := b.MemRead(a, 4)
		if binary.LittleEndian.Uint32(w)&0x7fffffff != 0x40000000 {
			t.Fatalf("owner not cleared at %x", a)
		}
	}
	if len(wakes) != 1 || wakes[0] != 0x1108 || len(c.robustLists) != 0 {
		t.Fatalf("wakes=%v registrations=%v", wakes, c.robustLists)
	}
}
func TestRobustListForeignOwnerAndInvalidHead(t *testing.T) {
	b := newTestBackend()
	mem := memory.NewSpace()
	_ = mem.Map(0x1000, 4096, 3, "robust")
	c := &Context{B: b, Mem: mem, Pid: 10}
	_ = sysSetRobustList(c, [6]uint64{^uint64(0) - 7, 24})
	c.ReleaseRobustList(10, func(uint64) { t.Fatal("invalid wake") })
	if got := sysGetRobustList(c, [6]uint64{99, 0x1000, 0x1008}); got != -3 {
		t.Fatalf("unknown tid=%d", got)
	}
	if got := sysGetRobustList(c, [6]uint64{0, 0, 0x1008}); got != -EFAULT {
		t.Fatalf("null output=%d", got)
	}
}
