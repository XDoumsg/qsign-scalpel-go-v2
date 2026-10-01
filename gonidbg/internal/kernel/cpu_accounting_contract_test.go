package kernel

import (
	"bytes"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
	"time"
)

// This verifies the declared zero-accounting model, NOT real CPU measurement.
func TestCPUAccountingContractAcrossInterfaces(t *testing.T) {
	b := newTestBackend()
	tid := 101
	c := &Context{B: b, Mem: memory.NewSpace(), Pid: 100, CurrentTID: func() int { return tid }}
	if err := c.Mem.Map(0x1000, 4096, 3, "outputs"); err != nil {
		t.Fatal(err)
	}
	check := func(size uint64, call func() int64) {
		t.Helper()
		sentinel := bytes.Repeat([]byte{0xa5}, int(size)+8)
		b.MemWrite(0x1000, sentinel)
		if got := call(); got < 0 {
			t.Fatalf("syscall %d", got)
		}
		got, _ := b.MemRead(0x1000, size+8)
		if !bytes.Equal(got[:size], make([]byte, int(size))) || !bytes.Equal(got[size:], sentinel[size:]) {
			t.Fatalf("CPU accounting or extent drift: %x", got)
		}
	}
	for _, epoch := range []int64{0, 1700000000} {
		c.Epoch = epoch
		for _, age := range []time.Duration{time.Second, 24 * time.Hour} {
			c.timeStart = time.Now().Add(-age)
			for _, id := range []int{101, 102} {
				tid = id
				for _, clock := range []uint64{2, 3} {
					check(16, func() int64 { return sysClockGettime(c, [6]uint64{clock, 0x1000}) })
				}
				for _, who := range []uint64{0, 1, ^uint64(0)} {
					check(144, func() int64 { return sysGetrusage(c, [6]uint64{who, 0x1000}) })
				}
				check(32, func() int64 { return sysTimes(c, [6]uint64{0x1000}) })
			}
		}
	}
}
