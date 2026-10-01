package kernel

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/sisi0318/gonidbg/internal/memory"
)

func TestGettimeofdayOptionalOutputs(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Epoch: 1700000000, Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 8192, 3, "mmap")
	b.MemWrite(0x2000, []byte{9, 9, 9, 9, 9, 9, 9, 9, 7})
	if got := sysGettimeofday(c, [6]uint64{0, 0x2000}); got != 0 {
		t.Fatal(got)
	}
	tz, _ := b.MemRead(0x2000, 9)
	for _, v := range tz[:8] {
		if v != 0 {
			t.Fatal(tz)
		}
	}
	if tz[8] != 7 {
		t.Fatal("timezone overrun")
	}
	c.B = &timesFaultBackend{newTestBackend()}
	for _, a := range [][6]uint64{{0x1000, 0}, {0, 0x2000}} {
		if got := sysGettimeofday(c, a); got != -EFAULT {
			t.Fatal(got)
		}
	}
	if got := sysGettimeofday(c, [6]uint64{}); got != 0 {
		t.Fatal(got)
	}
}

func TestClockDomains(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Epoch: 1700000000, timeStart: time.Now().Add(-2 * time.Second), Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, 3, "mmap")
	read := func(id uint64) (uint64, uint64) {
		t.Helper()
		if got := sysClockGettime(c, [6]uint64{id, 0x1000}); got != 0 {
			t.Fatal(got)
		}
		v, _ := b.MemRead(0x1000, 16)
		return binary.LittleEndian.Uint64(v), binary.LittleEndian.Uint64(v[8:])
	}
	for _, id := range []uint64{0, 5} {
		s, n := read(id)
		if s < 1700000002 || s > 1700000010 || n >= 1000000000 {
			t.Fatalf("wall clock%d=%d,%d", id, s, n)
		}
	}
	for _, id := range []uint64{1, 4, 6, 7} {
		s, n := read(id)
		if s < 2 || s > 10 || n >= 1000000000 {
			t.Fatalf("clock%d=%d,%d", id, s, n)
		}
	}
	for _, id := range []uint64{2, 3} {
		s, n := read(id)
		if s != 0 || n != 0 {
			t.Fatal("unaccounted CPU time must not be wall time")
		}
	}
	if got := sysClockGettime(c, [6]uint64{123, 0x1000}); got != -EINVAL {
		t.Fatal(got)
	}
	if got := sysClockGettime(c, [6]uint64{1, 0}); got != -EFAULT {
		t.Fatal(got)
	}
	c.B = &timesFaultBackend{newTestBackend()}
	if got := sysClockGettime(c, [6]uint64{1, 0x1000}); got != -EFAULT {
		t.Fatal(got)
	}
}

func TestClockIDABIAndInvalidOutputs(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, 3, "mmap")
	const output = 0x1010
	before := bytes.Repeat([]byte{0xa5}, 32)
	for _, id := range []uint64{2, 3, 0x100000002, 0xffffffff00000003} {
		b.MemWrite(output-8, before)
		if got := sysClockGettime(c, [6]uint64{id, output}); got != 0 {
			t.Fatalf("clockid=%#x: got %d", id, got)
		}
		got, _ := b.MemRead(output-8, 32)
		want := append([]byte(nil), before...)
		clear(want[8:24])
		if !bytes.Equal(got, want) {
			t.Fatalf("clockid=%#x: output/guards=%x want %x", id, got, want)
		}
	}
	// Unsupported fixed IDs and negative/dynamic clock IDs must not write.
	for _, id := range []uint64{8, 9, 10, 11, 123, 0x7fffffff, 0xffffffff, ^uint64(0), 0xfffffffa} {
		for _, ptr := range []uint64{output, 0} {
			b.MemWrite(output-8, before)
			if got := sysClockGettime(c, [6]uint64{id, ptr}); got != -EINVAL {
				t.Fatalf("clockid=%#x ptr=%#x: got %d want EINVAL", id, ptr, got)
			}
			got, _ := b.MemRead(output-8, 32)
			if !bytes.Equal(got, before) {
				t.Fatalf("invalid clockid=%#x modified output: %x", id, got)
			}
		}
	}
}

func TestGettimeofdayValidatesBothOutputs(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Epoch: 1700000000, Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, 3, "mmap")
	before := bytes.Repeat([]byte{0xa5}, 32)
	for _, args := range [][6]uint64{{0x1008, 0x3000}, {0x3000, 0x1008}} {
		b.MemWrite(0x1000, before)
		if got := sysGettimeofday(c, args); got != -EFAULT {
			t.Fatalf("args=%x: got %d want EFAULT", args, got)
		}
		got, _ := b.MemRead(0x1000, 32)
		if !bytes.Equal(got, before) {
			t.Fatal("invalid second output allowed partial write")
		}
	}
}

func TestGettimeofdayValueAndExtent(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Epoch: 1700000000, timeStart: time.Now().Add(-2 * time.Second), Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, 3, "mmap")
	before := bytes.Repeat([]byte{0xa5}, 48)
	b.MemWrite(0x1000, before)
	lower := c.nowTime().UnixMicro()
	if got := sysGettimeofday(c, [6]uint64{0x1008, 0x1020}); got != 0 {
		t.Fatalf("gettimeofday=%d", got)
	}
	upper := c.nowTime().UnixMicro()
	got, _ := b.MemRead(0x1000, 48)
	sec := int64(binary.LittleEndian.Uint64(got[8:16]))
	usec := int64(binary.LittleEndian.Uint64(got[16:24]))
	if usec < 0 || usec >= 1000000 || sec*1000000+usec < lower || sec*1000000+usec > upper {
		t.Fatalf("timeval=(%d,%d) outside [%d,%d] microseconds", sec, usec, lower, upper)
	}
	want := append([]byte(nil), before...)
	copy(want[8:24], got[8:24])
	clear(want[32:40])
	if !bytes.Equal(got, want) {
		t.Fatalf("timeval/timezone extent: got %x want %x", got, want)
	}
}

func TestRusageZeroAccountingAndExtent(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Epoch: 1700000000, timeStart: time.Now().Add(-time.Hour), Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, 3, "mmap")
	before := bytes.Repeat([]byte{0xa5}, 160)
	for _, who := range []uint64{0, 1, ^uint64(0), 0xffffffff} {
		b.MemWrite(0x1000, before)
		if got := sysGetrusage(c, [6]uint64{who, 0x1008}); got != 0 {
			t.Fatalf("who=%#x: got %d", who, got)
		}
		got, _ := b.MemRead(0x1000, 160)
		want := append([]byte(nil), before...)
		clear(want[8:152]) // two timeval CPU fields and fourteen 64-bit counters
		if !bytes.Equal(got, want) {
			t.Fatalf("who=%#x: accounting/guards=%x want %x", who, got, want)
		}
	}
	b.MemWrite(0x1000, before)
	if got := sysGetrusage(c, [6]uint64{2, 0x1008}); got != -EINVAL {
		t.Fatalf("invalid selector=%d", got)
	}
	got, _ := b.MemRead(0x1000, 160)
	if !bytes.Equal(got, before) {
		t.Fatal("invalid rusage selector modified output")
	}
	c.B = &timesFaultBackend{b}
	if got := sysGetrusage(c, [6]uint64{0, 0x1008}); got != -EFAULT {
		t.Fatalf("backend write failure=%d", got)
	}
}

func TestRusageSelectorsAndNull(t *testing.T) {
	c := &Context{B: newTestBackend(), Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, 3, "mmap")
	for _, who := range []uint64{0, 1, ^uint64(0), 0xffffffff} {
		if got := sysGetrusage(c, [6]uint64{who, 0x1000}); got != 0 {
			t.Fatalf("who=%x got=%d", who, got)
		}
	}
	if got := sysGetrusage(c, [6]uint64{2, 0x1000}); got != -EINVAL {
		t.Fatal(got)
	}
	if got := sysGetrusage(c, [6]uint64{0, 0}); got != -EFAULT {
		t.Fatal(got)
	}
}
