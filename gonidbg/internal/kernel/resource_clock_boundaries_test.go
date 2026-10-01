package kernel

import (
	"bytes"
	"testing"
	"time"

	"github.com/sisi0318/gonidbg/internal/memory"
)

func TestResourceClockMissingBackend(t *testing.T) {
	c := &Context{Mem: memory.NewSpace()}
	if err := c.Mem.Map(0x1000, 4096, 3, "output"); err != nil {
		t.Fatal(err)
	}
	for _, who := range []uint64{0, 1, ^uint64(0)} {
		if got := sysGetrusage(c, [6]uint64{who, 0x1000}); got != -EFAULT {
			t.Fatalf("rusage(%x)=%d", who, got)
		}
	}
	for _, id := range []uint64{0, 1, 2, 3, 4, 5, 6, 7} {
		if got := sysClockGettime(c, [6]uint64{id, 0x1000}); got != -EFAULT {
			t.Fatalf("clock(%d)=%d", id, got)
		}
	}
	if got := sysGetrusage(c, [6]uint64{2, 0x1000}); got != -EINVAL {
		t.Fatal(got)
	}
	if got := sysClockGettime(c, [6]uint64{8, 0x1000}); got != -EINVAL {
		t.Fatal(got)
	}
}

func TestRusageSelectorTruncationAndOutputBoundary(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	if err := c.Mem.Map(0x1000, 4096, 3, "output"); err != nil {
		t.Fatal(err)
	}
	const output = 0x2000 - 144
	for _, who := range []uint64{0x100000000, 0xffffffff00000001, 0x12345678ffffffff} {
		before := bytes.Repeat([]byte{0xa5}, 152)
		b.MemWrite(output-8, before)
		if got := sysGetrusage(c, [6]uint64{who, output}); got != 0 {
			t.Fatalf("who=%x: %d", who, got)
		}
		got, _ := b.MemRead(output-8, 152)
		clear(before[8:])
		if !bytes.Equal(got, before) {
			t.Fatalf("who=%x output=%x", who, got)
		}
	}
	for _, who := range []uint64{0, 1, ^uint64(0)} {
		for _, ptr := range []uint64{0, output + 1, ^uint64(0) - 143} {
			before := bytes.Repeat([]byte{0xa5}, 144)
			b.MemWrite(output, before)
			if got := sysGetrusage(c, [6]uint64{who, ptr}); got != -EFAULT {
				t.Fatalf("who=%x ptr=%x: %d", who, ptr, got)
			}
			got, _ := b.MemRead(output, 144)
			if !bytes.Equal(got, before) {
				t.Fatal("fault modified output")
			}
		}
	}
	for _, who := range []uint64{2, 0xffffffff00000002, 0xfffffffe} {
		if got := sysGetrusage(c, [6]uint64{who, 0}); got != -EINVAL {
			t.Fatalf("invalid selector %x: %d", who, got)
		}
	}
}

func TestTimesEpochBoundaries(t *testing.T) {
	for _, epoch := range []int64{-1, -2208988800, 1, 1700000000} {
		c := &Context{Epoch: epoch, timeStart: time.Now().Add(-24 * time.Hour)}
		if got := sysTimes(c, [6]uint64{}); got != 100 {
			t.Fatalf("epoch=%d ticks=%d", epoch, got)
		}
	}
	c := &Context{timeStart: time.Now().Add(-2 * time.Second)}
	sec, ns := c.elapsed()
	lower := sec*100 + ns/10000000
	got := sysTimes(c, [6]uint64{})
	sec, ns = c.elapsed()
	upper := sec*100 + ns/10000000
	if got < lower || got > upper {
		t.Fatalf("ticks=%d outside elapsed [%d,%d]", got, lower, upper)
	}
}
