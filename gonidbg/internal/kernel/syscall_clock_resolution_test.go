package kernel

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestClockResolutionAndCoarseGrid(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, 3, "clock")
	for id := uint64(0); id < 8; id++ {
		if got := table[SYS_clock_getres](c, [6]uint64{id | (7 << 32), 0}); got != 0 {
			t.Fatal(got)
		}
		if got := sysClockGetres(c, [6]uint64{id, 0x1000}); got != 0 {
			t.Fatal(got)
		}
		v, _ := b.MemRead(0x1000, 16)
		want := uint64(1)
		if id == 5 || id == 6 {
			want = 1000000
		}
		if binary.LittleEndian.Uint64(v) != 0 || binary.LittleEndian.Uint64(v[8:]) != want {
			t.Fatal(v)
		}
		if id == 5 || id == 6 {
			if got := sysClockGettime(c, [6]uint64{id, 0x1000}); got != 0 {
				t.Fatal(got)
			}
			v, _ = b.MemRead(0x1000, 16)
			if binary.LittleEndian.Uint64(v[8:])%want != 0 {
				t.Fatal("coarse off grid")
			}
		}
	}
	if got := sysClockGetres(c, [6]uint64{99, 0x9000}); got != -EINVAL {
		t.Fatal(got)
	}
	if got := sysClockGetres(c, [6]uint64{0, 0x1ff8}); got != -EFAULT {
		t.Fatal(got)
	}
}
