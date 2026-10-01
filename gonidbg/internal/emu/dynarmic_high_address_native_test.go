//go:build dynarmic && cgo

package emu

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// Addresses above the 32-bit direct page table must use far_pages, including
// reads that straddle the direct/far boundary or two far pages.
func TestDynarmicHighAddressReadNative(t *testing.T) {
	for _, tc := range []struct {
		name   string
		base   uint64
		offset uint64
	}{
		{"within_far_page", 0x100002000, 0x80},
		{"across_far_pages", 0x100002000, 0xffc},
		{"direct_to_far_page", 0xfffff000, 0xffc},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := newDynarmicBackend()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := b.Close(); err != nil {
					t.Error(err)
				}
			})
			const code, until = uint64(0x10000), uint64(0x20000)
			if err := b.MemMap(code, 0x1000, 7); err != nil {
				t.Fatal(err)
			}
			// ldr x0,[x0]; ret. Exercise guest callbacks as well as host MemRead.
			if err := b.MemWrite(code, []byte{0, 0, 0x40, 0xf9, 0xc0, 3, 0x5f, 0xd6}); err != nil {
				t.Fatal(err)
			}
			if err := b.MemMap(tc.base, 0x2000, 3); err != nil {
				t.Fatal(err)
			}
			addr := tc.base + tc.offset
			want := []byte{0x81, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
			if err := b.MemWrite(addr, want); err != nil {
				t.Fatal(err)
			}
			got, err := b.MemRead(addr, uint64(len(want)))
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("host read at %#x = %x, err=%v; want %x", addr, got, err, want)
			}
			load := func() error {
				if err := b.RegWrite(RegX0, addr); err != nil {
					t.Fatal(err)
				}
				if err := b.RegWrite(RegLR, until); err != nil {
					t.Fatal(err)
				}
				return b.Start(code, until)
			}
			if err := load(); err != nil {
				t.Fatalf("mapped guest read: %v", err)
			}
			value, err := b.RegRead(RegX0)
			if err != nil || value != binary.LittleEndian.Uint64(want) {
				t.Fatalf("guest read = %#x, err=%v; want %#x", value, err, binary.LittleEndian.Uint64(want))
			}
			// For cross-page loads, remove only the second page: an accessible
			// prefix must not mask the fault or produce a successful zero load.
			unmap := addr &^ uint64(0xfff)
			if tc.offset == 0xffc {
				unmap += 0x1000
			}
			if err := b.MemUnmap(unmap, 0x1000); err != nil {
				t.Fatal(err)
			}
			if err := load(); err == nil {
				t.Fatal("guest read after unmap succeeded; require a fault, never synthetic zero success")
			}
		})
	}
}
