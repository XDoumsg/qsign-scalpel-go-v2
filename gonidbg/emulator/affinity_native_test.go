//go:build unicorn && dynarmic

package emulator

import (
	"encoding/binary"
	"testing"
)

func TestNativeAffinityBounds(t *testing.T) { testAffinityBounds(t, []string{"unicorn", "dynarmic"}) }
func testAffinityBounds(t *testing.T, engines []string) {
	for _, engine := range engines {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			code := e.Alloc(4096, ProtAll)
			out := e.Alloc(4096, ProtRead|ProtWrite)
			words := []uint32{0xd2800f68, 0xd4000001, 0xd65f03c0}
			b := make([]byte, 12)
			for i, w := range words {
				binary.LittleEndian.PutUint32(b[i*4:], w)
			}
			if err := e.be.MemWrite(code, b); err != nil {
				t.Fatal(err)
			}
			call := func(n, ptr uint64) int64 {
				v, err := e.CallFunc(code, 0, n, ptr)
				if err != nil {
					t.Fatal(err)
				}
				return int64(v)
			}
			if got := call(8, out); got != 8 {
				t.Fatalf("affinity=%d", got)
			}
			mask, err := e.be.MemRead(out, 8)
			if err != nil || binary.LittleEndian.Uint64(mask) != 255 {
				t.Fatalf("mask=%x %v", mask, err)
			}
			f := e.newFiber(code, 0)
			for _, dead := range []bool{false, true} {
				if dead {
					f.state = fsDone
				}
				got, err := e.CallFunc(code, uint64(f.tid), 8, out)
				want := int64(8)
				if dead {
					want = -3
				}
				if err != nil || int64(got) != want {
					t.Fatalf("target dead=%v got=%d err=%v", dead, int64(got), err)
				}
			}
			if got := call(1, out); got != -22 {
				t.Fatalf("small=%d", got)
			}
			if err := e.be.MemProtect(out, 4096, ProtRead); err != nil {
				t.Fatal(err)
			}
			// Syscalls validate the memory.Space ledger as well as backend permissions.
			if err := e.mem.Protect(out, 4096, ProtRead); err != nil {
				t.Fatal(err)
			}
			if got := call(8, out); got != -14 {
				t.Fatalf("readonly=%d", got)
			}
		})
	}
}
