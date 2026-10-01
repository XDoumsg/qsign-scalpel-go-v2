package kernel

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
)

// Keep the permissive test backend: validation must reject illegal output
// ranges even when host-side MemWrite would accept them.
type mincoreWriteBackend struct {
	*testBackend
	writes int
}

func (b *mincoreWriteBackend) MemWrite(addr uint64, data []byte) error {
	b.writes++
	return b.testBackend.MemWrite(addr, data)
}

func mapMincoreRegions(t *testing.T, c *Context, regions ...memory.Region) {
	t.Helper()
	for _, r := range regions {
		if err := c.Mem.Map(r.Addr, r.Size, r.Prot, "mincore-test"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMincoreRejectedRangesDoNotWrite(t *testing.T) {
	const input = uint64(0x100000)
	for _, tc := range []struct {
		name    string
		length  uint64
		vec     uint64
		regions []memory.Region
		want    int64
	}{
		{"readonly-output", 4097, 0x9000, []memory.Region{{Addr: 0x9000, Size: 4096, Prot: emu.ProtRead}}, -EFAULT},
		{"unmapped-output", 4097, 0x9000, nil, -EFAULT},
		{"output-crosses-readonly-page", 4097, 0x9fff, []memory.Region{{Addr: 0x9000, Size: 4096, Prot: emu.ProtWrite}, {Addr: 0xa000, Size: 4096, Prot: emu.ProtRead}}, -EFAULT},
		{"output-crosses-hole", 4097, 0x9fff, []memory.Region{{Addr: 0x9000, Size: 4096, Prot: emu.ProtWrite}, {Addr: 0xb000, Size: 4096, Prot: emu.ProtWrite}}, -EFAULT},
		{"output-wraps-address-space", 4097, ^uint64(0), nil, -EFAULT},
		// A whole output block fits, but the final byte is invalid. Check that
		// preflight covers the entire vector before writing its first block.
		{"output-second-block-readonly", 4096*4096 + 1, 0x9000, []memory.Region{{Addr: 0x9000, Size: 4096, Prot: emu.ProtWrite}, {Addr: 0xa000, Size: 4096, Prot: emu.ProtRead}}, -EFAULT},
		{"output-second-block-unmapped", 4096*4096 + 1, 0x9000, []memory.Region{{Addr: 0x9000, Size: 4096, Prot: emu.ProtWrite}}, -EFAULT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &mincoreWriteBackend{testBackend: newTestBackend()}
			c := &Context{B: b, Mem: memory.NewSpace()}
			mapMincoreRegions(t, c, memory.Region{Addr: input, Size: tc.length, Prot: 0})
			mapMincoreRegions(t, c, tc.regions...)
			assertMincoreRejectedWithoutWrite(t, c, b, [6]uint64{input, tc.length, tc.vec}, tc.want)
		})
	}
}

func assertMincoreRejectedWithoutWrite(t *testing.T, c *Context, b *mincoreWriteBackend, args [6]uint64, want int64) {
	t.Helper()
	// Include both adjacent bytes; unsigned wrap is deliberate in the
	// overflow case and supported by this sparse, permissive backend.
	start := args[2] - 1
	size := (args[1]+4095)/4096 + 2
	before := bytes.Repeat([]byte{0xa5}, int(size))
	if err := b.testBackend.MemWrite(start, before); err != nil {
		t.Fatal(err)
	}
	if got := sysMincore(c, args); got != want {
		t.Fatalf("return=%d, want %d", got, want)
	}
	if b.writes != 0 {
		t.Fatalf("rejected request made %d backend writes", b.writes)
	}
	after, err := b.MemRead(start, size)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, before) {
		t.Fatal("rejected request changed output or adjacent sentinel bytes")
	}
}

func TestMincoreInputHolesDoNotWrite(t *testing.T) {
	for _, hole := range []uint64{0x1000, 0x2000, 0x3000} {
		t.Run(fmt.Sprintf("hole-%x", hole), func(t *testing.T) {
			b := &mincoreWriteBackend{testBackend: newTestBackend()}
			c := &Context{B: b, Mem: memory.NewSpace()}
			mapMincoreRegions(t, c,
				memory.Region{Addr: 0x1000, Size: 3 * 4096, Prot: 0},
				memory.Region{Addr: 0x9000, Size: 4096, Prot: emu.ProtWrite})
			c.Mem.Munmap(hole, 4096)
			assertMincoreRejectedWithoutWrite(t, c, b, [6]uint64{0x1000, 2*4096 + 1, 0x9000}, -12)
		})
	}
}

func TestMincoreVectorSizeAndPageBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		length uint64
		pages  int
		vec    uint64
	}{
		{"zero-length", 0, 0, 0x9fff},
		{"one-byte", 1, 1, 0x9fff},
		{"one-page", 4096, 1, 0x9fff},
		{"partial-second-page", 4097, 2, 0x9fff},
		{"two-pages", 8192, 2, 0x9ffe},
		{"partial-third-page", 8193, 3, 0x9ffe},
		{"full-output-block", 4096 * 4096, 4096, 0x9000},
		{"partial-second-output-block", 4096*4096 + 1, 4097, 0x9000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &mincoreWriteBackend{testBackend: newTestBackend()}
			c := &Context{B: b, Mem: memory.NewSpace()}
			// Separate adjacent input mappings exercise mappedRange's walk;
			// PROT_NONE pages still count as mapped in this residency model.
			mapMincoreRegions(t, c,
				memory.Region{Addr: 0x100000, Size: 4096, Prot: emu.ProtRead},
				memory.Region{Addr: 0x101000, Size: 4096 * 4096, Prot: 0},
				memory.Region{Addr: 0x9000, Size: 4096, Prot: emu.ProtWrite})
			secondProt := emu.ProtRead
			if tc.vec+uint64(tc.pages) > 0xa000 {
				secondProt = emu.ProtWrite
			}
			mapMincoreRegions(t, c, memory.Region{Addr: 0xa000, Size: 4096, Prot: secondProt})
			before := bytes.Repeat([]byte{0xa5}, tc.pages+2)
			if err := b.testBackend.MemWrite(tc.vec-1, before); err != nil {
				t.Fatal(err)
			}
			if got := table[SYS_mincore](c, [6]uint64{0x100000, tc.length, tc.vec}); got != 0 {
				t.Fatalf("return=%d", got)
			}
			want := bytes.Repeat([]byte{1}, tc.pages+2)
			want[0], want[len(want)-1] = 0xa5, 0xa5
			after, err := b.MemRead(tc.vec-1, uint64(len(want)))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, want) {
				t.Fatalf("expected exactly %d resident bytes with both sentinels unchanged", tc.pages)
			}
			if tc.pages == 0 && b.writes != 0 {
				t.Fatalf("zero-length request made %d writes", b.writes)
			}
		})
	}
}
