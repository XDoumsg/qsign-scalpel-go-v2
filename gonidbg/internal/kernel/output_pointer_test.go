package kernel

import (
	"bytes"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestClockResourceOutputPermissions(t *testing.T) {
	for _, tc := range []struct {
		name string
		size uint64
		call func(*Context, uint64) int64
	}{
		{"times", 32, func(c *Context, p uint64) int64 { return sysTimes(c, [6]uint64{p}) }},
		{"clock", 16, func(c *Context, p uint64) int64 { return sysClockGettime(c, [6]uint64{0, p}) }},
		{"timeval", 16, func(c *Context, p uint64) int64 { return sysGettimeofday(c, [6]uint64{p}) }},
		{"timezone", 8, func(c *Context, p uint64) int64 { return sysGettimeofday(c, [6]uint64{0, p}) }},
		{"rusage", 144, func(c *Context, p uint64) int64 { return sysGetrusage(c, [6]uint64{0, p}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newTestBackend()
			c := &Context{B: b, Mem: memory.NewSpace(), Epoch: 1}
			c.Mem.Map(0x1000, 4096, 3, "mmap")
			c.Mem.Map(0x2000, 4096, 1, "mmap")
			for _, p := range []uint64{0x4000, 0x2000, 0x2000 - tc.size + 1, ^uint64(0) - 3} {
				before := bytes.Repeat([]byte{0xa5}, int(tc.size))
				b.MemWrite(p, before)
				if got := tc.call(c, p); got != -EFAULT {
					t.Fatalf("ptr=%x got=%d", p, got)
				}
				after, _ := b.MemRead(p, tc.size)
				if !bytes.Equal(before, after) {
					t.Fatal("failed request wrote bytes")
				}
			}
			if got := tc.call(c, 0x2000-tc.size); got < 0 {
				t.Fatalf("exact boundary=%d", got)
			}
		})
	}
}
