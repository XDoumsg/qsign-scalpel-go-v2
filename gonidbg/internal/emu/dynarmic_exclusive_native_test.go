//go:build dynarmic && cgo

package emu

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
)

// These tests run tiny guest instruction sequences, without loading a signer.
// Far addresses force callbacks on both supported JIT hosts.
func TestDynarmicExclusiveNative(t *testing.T) {
	for _, addr := range []uint64{0x30000, 0x100030000} {
		for _, width := range []int{1, 2, 4, 8, 16} {
			for _, scenario := range []string{"success", "mismatch", "clrex", "no_load", "twice", "host_same_value", "host_copy", "context", "protect", "remap", "read_only"} {
				name := fmt.Sprintf("%s/%d", scenario, width)
				if addr > 0xffffffff {
					name += "/far"
				}
				t.Run(name, func(t *testing.T) {
					b, err := newDynarmicBackend()
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := b.Close(); err != nil {
							t.Error(err)
						}
					})
					must := func(err error) {
						t.Helper()
						if err != nil {
							t.Fatal(err)
						}
					}
					const code, until = uint64(0x10000), uint64(0x20000)
					must(b.MemMap(code, 0x1000, 7))
					must(b.MemMap(addr, 0x1000, 3))
					old := make([]byte, width)
					old[0] = 0x11
					if width == 16 {
						old[8] = 0x33
					}
					must(b.MemWrite(addr, old))
					// ldxr{b,h} w1,[x0] / ldxr x1,[x0] / ldxp x1,x4,[x0]
					loads := map[int]uint32{1: 0x085f7c01, 2: 0x485f7c01, 4: 0x885f7c01, 8: 0xc85f7c01, 16: 0xc87f1001}
					// stxr{b,h} w2,w3,[x0] / stxr w2,x3,[x0] / stxp w2,x3,x5,[x0]
					stores := map[int]uint32{1: 0x08027c03, 2: 0x48027c03, 4: 0x88027c03, 8: 0xc8027c03, 16: 0xc8221403}
					put := func(at uint64, insns ...uint32) {
						t.Helper()
						p := make([]byte, len(insns)*4)
						for i, v := range insns {
							binary.LittleEndian.PutUint32(p[i*4:], v)
						}
						must(b.MemWrite(at, p))
					}
					// Keep code writes before the reservation is established.
					put(code, loads[width], 0xd65f03c0)
					sequence := []uint32{}
					if scenario == "clrex" {
						sequence = append(sequence, 0xd5033f5f)
					}
					if scenario == "mismatch" {
						// strb w6,[x0], changing the loaded value through the ordinary-store path.
						sequence = append(sequence, 0x39000006)
					}
					sequence = append(sequence, stores[width])
					if scenario == "twice" {
						sequence = append(sequence, stores[width])
					}
					sequence = append(sequence, 0xd65f03c0)
					put(code+0x100, sequence...)
					must(b.RegWrite(RegX0, addr))
					must(b.RegWrite(RegX3, 0x22))
					must(b.RegWrite(RegX5, 0x44))
					must(b.RegWrite(RegX6, 0x55))
					must(b.RegWrite(RegLR, until))
					if scenario == "read_only" {
						must(b.MemProtect(addr, 0x1000, 1))
					}
					if scenario != "no_load" {
						must(b.Start(code, until))
					}
					switch scenario {
					case "host_same_value":
						must(b.MemWrite(addr, old))
					case "host_copy":
						must(b.(*dynarmicBackend).MemCopy(addr+0x100, addr, uint64(width)))
					case "context":
						ctx, err := b.SaveContext()
						must(err)
						defer ctx.Free()
						must(b.RestoreContext(ctx))
					case "protect":
						must(b.MemProtect(addr, 0x1000, 3))
					case "remap":
						must(b.MemUnmap(addr, 0x1000))
						must(b.MemMap(addr, 0x1000, 3))
						must(b.MemWrite(addr, old))
					}
					err = b.Start(code+0x100, until)
					if scenario == "read_only" {
						if err == nil {
							t.Fatal("exclusive write to read-only memory did not fault")
						}
					} else {
						must(err)
					}
					status, err := b.RegRead(RegX2)
					must(err)
					if scenario == "success" {
						if status != 0 {
							t.Fatalf("STXR status = %d, want success", status)
						}
					} else if scenario != "read_only" && status != 1 {
						t.Fatalf("STXR status = %d, want failure", status)
					}
					want := append([]byte(nil), old...)
					if scenario == "success" || scenario == "twice" {
						want[0] = 0x22
						if width == 16 {
							want[8] = 0x44
						}
					}
					if scenario == "mismatch" {
						want[0] = 0x55
					}
					got, err := b.MemRead(addr, uint64(width))
					must(err)
					if !bytes.Equal(got, want) {
						t.Fatalf("memory = %x, want %x", got, want)
					}
				})
			}
		}
	}
}
