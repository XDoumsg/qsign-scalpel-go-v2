package emulator

import (
	"bytes"
	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/internal/emu"
	"testing"
)

type regionBackend struct {
	exceptionBackend
	data   []byte
	writes int
}

func (b *regionBackend) MemWrite(addr uint64, data []byte) error {
	copy(b.data[int(addr):], data)
	b.writes++
	return nil
}

func TestJNIStringRegions(t *testing.T) {
	for _, tc := range []struct {
		name          string
		idx           int
		start, length uint32
		want          []byte
		fault         bool
	}{
		{"UTF16 pair", 220, 2, 2, []byte{0x3d, 0xd8, 0, 0xde}, false},
		{"UTF16 half", 220, 2, 1, []byte{0x3d, 0xd8}, false},
		{"MUTF8 NUL pair", 221, 1, 3, []byte{0xc0, 0x80, 0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80}, false},
		{"MUTF8 half", 221, 3, 1, []byte{0xed, 0xb8, 0x80}, false},
		{"empty end", 221, 5, 0, nil, false},
		{"negative start", 220, ^uint32(0), 1, nil, true},
		{"negative length", 221, 1, ^uint32(0), nil, true},
		{"overflow", 220, 0x7fffffff, 0x7fffffff, nil, true},
		{"past end", 221, 5, 1, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &regionBackend{exceptionBackend: exceptionBackend{regs: map[emu.Reg]uint64{}}, data: bytes.Repeat([]byte{0xaa}, 32)}
			e := &Emulator{be: b, vm: dvm.NewVM()}
			b.regs[emu.RegX1] = uint64(dvm.NewString(e.vm, "A\x00😀Z"))
			b.regs[emu.RegX2] = uint64(tc.start)
			b.regs[emu.RegX3] = uint64(tc.length)
			b.regs[emu.RegX4] = 4
			e.handleJNI(tc.idx, b)
			if e.vm.ExceptionCheck() != tc.fault {
				t.Fatalf("exception=%v", e.vm.ExceptionCheck())
			}
			want := bytes.Repeat([]byte{0xaa}, 32)
			copy(want[4:], tc.want)
			if !bytes.Equal(b.data, want) {
				t.Fatalf("buffer=%x want=%x", b.data, want)
			}
			if (tc.fault || len(tc.want) == 0) && b.writes != 0 {
				t.Fatal("unexpected write")
			}
		})
	}
}
