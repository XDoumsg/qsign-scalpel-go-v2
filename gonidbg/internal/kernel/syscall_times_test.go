package kernel

import (
	"bytes"
	"errors"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

type timesFaultBackend struct{ *testBackend }

func (b *timesFaultBackend) MemWrite(uint64, []byte) error { return errors.New("unmapped") }

func TestTimesARM64DispatchAndWriteback(t *testing.T) {
	if SYS_times != 153 || SYS_setsockopt != 208 || Names[153] != "times" || Names[208] != "setsockopt" {
		t.Fatal("incorrect AArch64 syscall mapping")
	}
	be := newTestBackend()
	be.MemWrite(0x4000, bytes.Repeat([]byte{0xaa}, 40))
	c := &Context{B: be, Epoch: 1, Mem: memory.NewSpace()}
	c.Mem.Map(0x4000, 4096, 3, "mmap")
	if got := table[153](c, [6]uint64{0x4000}); got != 100 {
		t.Fatalf("ticks=%d want 100", got)
	}
	got, _ := be.MemRead(0x4000, 40)
	if !bytes.Equal(got[:32], make([]byte, 32)) || !bytes.Equal(got[32:], bytes.Repeat([]byte{0xaa}, 8)) {
		t.Fatalf("bad tms extent: %x", got)
	}
}

func TestTimesFaultAndNullBuffer(t *testing.T) {
	c := &Context{B: &timesFaultBackend{newTestBackend()}, Epoch: 1}
	if got := sysTimes(c, [6]uint64{0x4000}); got != -EFAULT {
		t.Fatalf("fault=%d", got)
	}
	if got := sysTimes(c, [6]uint64{}); got != 100 {
		t.Fatalf("null buffer ticks=%d", got)
	}
}
