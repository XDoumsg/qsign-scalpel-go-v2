package kernel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
)

// Linux arm64 uses LP64: 8-byte longs, procs at 80, totalhigh at 88,
// mem_unit at 104, and four bytes of tail padding (112 bytes in total).
func TestSysinfoARM64LayoutAndBounds(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, emu.ProtRead|emu.ProtWrite, "sysinfo")
	const ptr = uint64(0x2000 - 112)
	before := bytes.Repeat([]byte{0xa5}, 144)
	if err := b.MemWrite(ptr-16, before); err != nil {
		t.Fatal(err)
	}
	if got := table[SYS_sysinfo](c, [6]uint64{ptr}); got != 0 {
		t.Fatalf("sysinfo = %d, want 0", got)
	}
	after, err := b.MemRead(ptr-16, 144)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after[:16], before[:16]) || !bytes.Equal(after[128:], before[128:]) {
		t.Fatalf("sysinfo wrote outside its 112-byte ARM64 result: %x", after)
	}
	// These are the deterministic guest model values, not host measurements.
	var want [112]byte
	binary.LittleEndian.PutUint64(want[0:], 1000)
	binary.LittleEndian.PutUint64(want[32:], 4*1024*1024*1024)
	binary.LittleEndian.PutUint64(want[40:], 2*1024*1024*1024)
	binary.LittleEndian.PutUint16(want[80:], 64)
	binary.LittleEndian.PutUint32(want[104:], 1)
	if !bytes.Equal(after[16:128], want[:]) {
		t.Fatalf("sysinfo model/layout = %x, want %x", after[16:128], want)
	}
}

func TestSysinfoRejectsInvalidOutputWithoutWriting(t *testing.T) {
	for _, tc := range []struct {
		name string
		ptr  uint64
	}{
		{"null", 0},
		{"unmapped", 0x4000},
		{"read-only", 0x2000},
		{"cross-read-only", 0x2000 - 111},
		{"cross-unmapped", 0x4000 - 111},
		{"overflow", ^uint64(0) - 55},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newTestBackend()
			c := &Context{B: b, Mem: memory.NewSpace()}
			c.Mem.Map(0x1000, 4096, emu.ProtRead|emu.ProtWrite, "sysinfo")
			c.Mem.Map(0x2000, 4096, emu.ProtRead, "readonly")
			c.Mem.Map(0x3000, 4096, emu.ProtRead|emu.ProtWrite, "sysinfo")
			before := bytes.Repeat([]byte{0xa5}, 128)
			if err := b.MemWrite(tc.ptr, before); err != nil {
				t.Fatal(err)
			}
			if got := sysSysinfo(c, [6]uint64{tc.ptr}); got != -EFAULT {
				t.Fatalf("sysinfo = %d, want -EFAULT", got)
			}
			after, err := b.MemRead(tc.ptr, 128)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, before) {
				t.Fatal("invalid output was modified")
			}
		})
	}
}

type sysinfoFailWriteBackend struct {
	*testBackend
	writes int
}

func (b *sysinfoFailWriteBackend) MemWrite(uint64, []byte) error {
	b.writes++
	return errors.New("injected sysinfo copyout failure")
}

func TestSysinfoReportsBackendWriteFailure(t *testing.T) {
	b := &sysinfoFailWriteBackend{testBackend: newTestBackend()}
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, emu.ProtRead|emu.ProtWrite, "sysinfo")
	if got := sysSysinfo(c, [6]uint64{0x1000}); got != -EFAULT {
		t.Fatalf("sysinfo = %d, want -EFAULT", got)
	}
	if b.writes != 1 {
		t.Fatalf("write attempts = %d, want 1", b.writes)
	}
}
