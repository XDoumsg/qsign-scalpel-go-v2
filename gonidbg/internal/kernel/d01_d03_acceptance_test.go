package kernel

import (
	"bytes"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
)

func TestD01TimesAndSetsockoptARM64Contract(t *testing.T) {
	if SYS_times != 153 || SYS_setsockopt != 208 {
		t.Fatalf("syscall numbers: times=%d setsockopt=%d", SYS_times, SYS_setsockopt)
	}
	if Names[SYS_times] != "times" || Names[SYS_setsockopt] != "setsockopt" {
		t.Fatalf("syscall names: times=%q setsockopt=%q", Names[SYS_times], Names[SYS_setsockopt])
	}
	if table[SYS_times] == nil || table[SYS_setsockopt] == nil {
		t.Fatal("D01 handlers are not registered")
	}

	b := newTestBackend()
	c := &Context{B: b, Epoch: 2, Mem: memory.NewSpace()}
	if err := c.Mem.Map(0x4000, 4096, emu.ProtRead|emu.ProtWrite, "d01"); err != nil {
		t.Fatal(err)
	}
	if err := b.MemWrite(0x4000, bytes.Repeat([]byte{0xa5}, 40)); err != nil {
		t.Fatal(err)
	}
	if got := table[SYS_times](c, [6]uint64{0x4000}); got != 100 {
		t.Fatalf("times ticks=%d, want 100 for one emulated second", got)
	}
	written, err := b.MemRead(0x4000, 40)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(written[:32], make([]byte, 32)) || !bytes.Equal(written[32:], bytes.Repeat([]byte{0xa5}, 8)) {
		t.Fatalf("times wrote outside tms32: %x", written)
	}
	if got := table[SYS_times](c, [6]uint64{}); got != 100 {
		t.Fatalf("times(NULL)=%d, want 100", got)
	}
	if got := table[SYS_setsockopt](c, [6]uint64{^uint64(0), 1, 2, 0x4000, 4}); got != -EBADF {
		t.Fatalf("setsockopt invalid fd=%d, want EBADF", got)
	}
	// Unlike the existing fault test with no mapping ledger, this reaches
	// the backend write and checks propagation of its error.
	c.B = &timesFaultBackend{b}
	if got := table[SYS_times](c, [6]uint64{0x4000}); got != -EFAULT {
		t.Fatalf("mapped times backend failure=%d, want EFAULT", got)
	}
}

func TestD03MincoreMappedPagesAndUnmapAcceptance(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	if err := c.Mem.Map(0x1000, 0x2000, emu.ProtNone, "d03-input"); err != nil {
		t.Fatal(err)
	}
	if err := c.Mem.Map(0x9000, 0x1000, emu.ProtRead|emu.ProtWrite, "d03-vec"); err != nil {
		t.Fatal(err)
	}
	if err := b.MemWrite(0x9000, bytes.Repeat([]byte{0xa5}, 4)); err != nil {
		t.Fatal(err)
	}

	if got := table[SYS_mincore](c, [6]uint64{0x1000, 4097, 0x9000}); got != 0 {
		t.Fatalf("mincore(PROT_NONE mapped range)=%d, want success", got)
	}
	vec, err := b.MemRead(0x9000, 4)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(vec, []byte{1, 1, 0xa5, 0xa5}) {
		t.Fatalf("mincore vec=%x, want two resident pages and untouched tail", vec)
	}

	c.Mem.Munmap(0x2000, 0x1000)
	if got := table[SYS_mincore](c, [6]uint64{0x1000, 0x2000, 0x9000}); got != -12 {
		t.Fatalf("mincore after unmap=%d, want ENOMEM", got)
	}
}
