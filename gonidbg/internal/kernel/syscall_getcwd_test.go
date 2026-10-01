package kernel

import (
	"bytes"
	"errors"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
)

type getcwdTestBackend struct {
	*testBackend
	writes int
	fail   bool
}

func (b *getcwdTestBackend) MemWrite(addr uint64, data []byte) error {
	b.writes++
	if b.fail {
		return errors.New("injected getcwd copyout failure")
	}
	return b.testBackend.MemWrite(addr, data)
}

func TestGetcwdSizeAndOutputBounds(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ptr, size uint64
		want      int64
	}{
		{"size-zero", 0x1000, 0, -ERANGE},
		{"no-room-for-nul", 0x1000, 1, -ERANGE},
		{"size-before-pointer", 0, 1, -ERANGE},
		{"exact-size", 0x1000, 2, 2},
		{"larger-buffer", 0x1000, 32, 2},
		{"exact-mapping-end", 0x1ffe, 2, 2},
		{"only-result-needs-mapping", 0x1ffe, ^uint64(0), 2},
		{"adjacent-writable-mappings", 0x4fff, 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &getcwdTestBackend{testBackend: newTestBackend()}
			c := &Context{B: b, Mem: memory.NewSpace()}
			c.Mem.Map(0x1000, 4096, emu.ProtRead|emu.ProtWrite, "cwd")
			c.Mem.Map(0x4000, 4096, emu.ProtWrite, "cwd")
			c.Mem.Map(0x5000, 4096, emu.ProtRead|emu.ProtWrite, "cwd-next")
			before := bytes.Repeat([]byte{0xa5}, 34)
			if err := b.testBackend.MemWrite(tc.ptr, before); err != nil {
				t.Fatal(err)
			}
			if got := table[SYS_getcwd](c, [6]uint64{tc.ptr, tc.size}); got != tc.want {
				t.Fatalf("getcwd = %d, want %d", got, tc.want)
			}
			want := append([]byte(nil), before...)
			wantWrites := 0
			if tc.want == 2 {
				copy(want, []byte{'/', 0})
				wantWrites = 1
			}
			after, err := b.MemRead(tc.ptr, uint64(len(before)))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, want) {
				t.Fatalf("output = %x, want %x", after, want)
			}
			if b.writes != wantWrites {
				t.Fatalf("writes = %d, want %d", b.writes, wantWrites)
			}
		})
	}
}

func TestGetcwdRejectsInvalidOutputWithoutWriting(t *testing.T) {
	for _, tc := range []struct {
		name string
		ptr  uint64
	}{
		{"null", 0},
		{"read-only", 0x2000},
		{"nul-on-read-only-page", 0x1fff},
		{"hole", 0x4000},
		{"nul-in-hole", 0x3fff},
		{"overflow", ^uint64(0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &getcwdTestBackend{testBackend: newTestBackend()}
			c := &Context{B: b, Mem: memory.NewSpace()}
			c.Mem.Map(0x1000, 4096, emu.ProtRead|emu.ProtWrite, "cwd")
			c.Mem.Map(0x2000, 4096, emu.ProtRead, "readonly")
			c.Mem.Map(0x3000, 4096, emu.ProtRead|emu.ProtWrite, "cwd")
			c.Mem.Map(0x5000, 4096, emu.ProtRead|emu.ProtWrite, "after-hole")
			before := []byte{0xa5, 0xa5}
			if err := b.testBackend.MemWrite(tc.ptr, before); err != nil {
				t.Fatal(err)
			}
			if got := sysGetcwd(c, [6]uint64{tc.ptr, 2}); got != -EFAULT {
				t.Fatalf("getcwd = %d, want -EFAULT", got)
			}
			if b.writes != 0 {
				t.Fatalf("invalid output caused %d writes", b.writes)
			}
			after, err := b.MemRead(tc.ptr, 2)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, before) {
				t.Fatalf("invalid output changed: %x", after)
			}
		})
	}
}

func TestGetcwdReportsBackendWriteFailure(t *testing.T) {
	b := &getcwdTestBackend{testBackend: newTestBackend(), fail: true}
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, emu.ProtRead|emu.ProtWrite, "cwd")
	if got := sysGetcwd(c, [6]uint64{0x1000, 2}); got != -EFAULT {
		t.Fatalf("getcwd = %d, want -EFAULT", got)
	}
	if b.writes != 1 {
		t.Fatalf("write attempts = %d, want 1", b.writes)
	}
}
