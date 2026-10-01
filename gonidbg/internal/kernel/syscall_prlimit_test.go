package kernel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/sisi0318/gonidbg/internal/memory"
)

func TestPrlimitReadOnlyResources(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace(), Pid: 123}
	c.Mem.Map(0x1000, 4096, 3, "mmap")
	for resource := uint64(0); resource < 16; resource++ {
		want := [2]uint64{}
		supported := true
		switch resource {
		case 3:
			want = [2]uint64{8 * 1024 * 1024, 8 * 1024 * 1024}
		case 7:
			want = [2]uint64{1024, 4096}
		case 9:
			want = [2]uint64{^uint64(0), ^uint64(0)}
		default:
			supported = false
		}
		before := bytes.Repeat([]byte{0xa5}, 16)
		b.MemWrite(0x1000, before)
		got := sysPrlimit64(c, [6]uint64{0, resource, 0, 0x1000})
		data, _ := b.MemRead(0x1000, 16)
		if !supported {
			if got != -ENOSYS || !bytes.Equal(data, before) {
				t.Fatalf("resource=%d ret=%d output=%x", resource, got, data)
			}
			continue
		}
		if got != 0 || binary.LittleEndian.Uint64(data[:8]) != want[0] || binary.LittleEndian.Uint64(data[8:]) != want[1] {
			t.Fatalf("resource=%d ret=%d output=%x want=%v", resource, got, data, want)
		}
		if got := sysPrlimit64(c, [6]uint64{123, resource}); got != 0 {
			t.Fatalf("null output resource=%d ret=%d", resource, got)
		}
	}
	for _, resource := range []uint64{16, 100, ^uint64(0)} {
		if got := sysPrlimit64(c, [6]uint64{0, resource}); got != -EINVAL {
			t.Fatalf("invalid resource=%x ret=%d", resource, got)
		}
	}
	if got := sysPrlimit64(c, [6]uint64{1<<32 | 123, 1<<32 | 7}); got != 0 {
		t.Fatalf("32-bit ABI truncation=%d", got)
	}
}

func TestPrlimitGuestPID(t *testing.T) {
	c := &Context{Pid: 123, CurrentTID: func() int { return 124 }}
	for _, pid := range []uint64{0, 123, 124} {
		if got := sysPrlimit64(c, [6]uint64{pid, 7}); got != 0 {
			t.Fatalf("pid=%d ret=%d", pid, got)
		}
	}
	for _, pid := range []uint64{125, ^uint64(0)} {
		if got := sysPrlimit64(c, [6]uint64{pid, 7}); got != -3 {
			t.Fatalf("unknown pid=%d ret=%d", pid, got)
		}
	}
	c.ThreadExists = func(pid int) bool { return pid == 123 || pid == 125 }
	if got := sysPrlimit64(c, [6]uint64{125, 7}); got != 0 {
		t.Fatalf("live sibling=%d", got)
	}
	if got := sysPrlimit64(c, [6]uint64{124, 7}); got != -3 {
		t.Fatalf("callback rejects stale task=%d", got)
	}
}

func TestPrlimitPointersAndRejectedSets(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, 3, "mmap")
	c.Mem.Map(0x2000, 4096, 1, "mmap")
	c.Mem.Map(0x3000, 4096, 2, "mmap")
	for _, ptr := range []uint64{0x4000, 0x2000, 0x1ff1, ^uint64(0) - 7} {
		before := bytes.Repeat([]byte{0xa5}, 16)
		b.MemWrite(ptr, before)
		if got := sysPrlimit64(c, [6]uint64{0, 7, 0, ptr}); got != -EFAULT {
			t.Fatalf("old ptr=%x ret=%d", ptr, got)
		}
		after, _ := b.MemRead(ptr, 16)
		if !bytes.Equal(before, after) {
			t.Fatalf("old ptr=%x changed on rejection", ptr)
		}
	}
	if got := sysPrlimit64(c, [6]uint64{0, 7, 0, 0x1ff0}); got != 0 {
		t.Fatalf("exact output boundary=%d", got)
	}
	before := bytes.Repeat([]byte{0xa5}, 16)
	b.MemWrite(0x1000, before)
	for _, ptr := range []uint64{0x4000, 0x3000, 0x2ff1, ^uint64(0) - 7} {
		if got := sysPrlimit64(c, [6]uint64{0, 7, ptr, 0x1000}); got != -EFAULT {
			t.Fatalf("new ptr=%x ret=%d", ptr, got)
		}
	}
	for _, limits := range [][2]uint64{{^uint64(0), ^uint64(0)}, {4096, 1024}} {
		var data [16]byte
		binary.LittleEndian.PutUint64(data[:8], limits[0])
		binary.LittleEndian.PutUint64(data[8:], limits[1])
		b.MemWrite(0x2ff0, data[:])
		want := int64(-EPERM)
		if limits[0] > limits[1] {
			want = -EINVAL
		}
		if got := sysPrlimit64(c, [6]uint64{0, 7, 0x2ff0, 0x1000}); got != want {
			t.Fatalf("set=%v ret=%d want=%d", limits, got, want)
		}
	}
	after, _ := b.MemRead(0x1000, 16)
	if !bytes.Equal(before, after) {
		t.Fatal("rejected set wrote old_limit")
	}
	if got := sysPrlimit64(c, [6]uint64{0, 7, 0, 0x1000}); got != 0 {
		t.Fatalf("query after set rejection=%d", got)
	}
	after, _ = b.MemRead(0x1000, 16)
	if binary.LittleEndian.Uint64(after[:8]) != 1024 || binary.LittleEndian.Uint64(after[8:]) != 4096 {
		t.Fatal("rejected set changed limits")
	}
}

func TestPrlimitSetAndEnforceFdLimit(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace(), UID: 10000}
	c.Mem.Map(0x1000, 0x3000, 3, "mmap")
	var lim [16]byte
	binary.LittleEndian.PutUint64(lim[0:], 4)
	binary.LittleEndian.PutUint64(lim[8:], 4)
	b.MemWrite(0x1000, lim[:])
	if got := sysPrlimit64(c, [6]uint64{0, RLimitNoFile, 0x1000, 0x2000}); got != 0 {
		t.Fatalf("set=%d", got)
	}
	var old [16]byte
	b.MemRead(0x2000, 16)
	if got := sysPrlimit64(c, [6]uint64{0, RLimitNoFile, 0, 0x2000}); got != 0 {
		t.Fatal(got)
	}
	b.MemRead(0x2000, 16)
	_ = old
	if got := c.allocFd(); got != 3 {
		t.Fatalf("fd=%d", got)
	}
	c.fdTable()[3] = &openFile{}
	if got := c.allocFd(); got != -1 {
		t.Fatalf("limit bypass fd=%d", got)
	}
}

func TestPrlimitNonrootCannotRaiseHard(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace(), UID: 10000}
	c.Mem.Map(0x1000, 0x1000, 3, "mmap")
	var lim [16]byte
	binary.LittleEndian.PutUint64(lim[0:], 1024)
	binary.LittleEndian.PutUint64(lim[8:], 8192)
	b.MemWrite(0x1000, lim[:])
	if got := sysPrlimit64(c, [6]uint64{0, RLimitNoFile, 0x1000, 0}); got != -EPERM {
		t.Fatalf("nonroot=%d", got)
	}
}

type prlimitFaultBackend struct {
	*testBackend
	short bool
}

func (b *prlimitFaultBackend) MemRead(uint64, uint64) ([]byte, error) {
	if b.short {
		return make([]byte, 8), nil
	}
	return nil, errors.New("read failed")
}
func (b *prlimitFaultBackend) MemWrite(uint64, []byte) error { return errors.New("write failed") }

func TestPrlimitBackendFaults(t *testing.T) {
	b := &prlimitFaultBackend{testBackend: newTestBackend()}
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, 3, "mmap")
	for _, args := range [][6]uint64{{0, 7, 0, 0x1000}, {0, 7, 0x1000}} {
		if got := sysPrlimit64(c, args); got != -EFAULT {
			t.Fatalf("backend failure=%d", got)
		}
	}
	b.short = true
	if got := sysPrlimit64(c, [6]uint64{0, 7, 0x1000}); got != -EFAULT {
		t.Fatalf("short read=%d", got)
	}
	c.B = nil
	if got := sysPrlimit64(c, [6]uint64{0, 7, 0, 0x1000}); got != -EFAULT {
		t.Fatalf("nil backend=%d", got)
	}
}
