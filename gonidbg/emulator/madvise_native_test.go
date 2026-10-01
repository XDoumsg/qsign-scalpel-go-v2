//go:build unicorn && dynarmic

package emulator

import (
	"encoding/binary"
	"testing"
)

func TestNativeAnonymousDontneed(t *testing.T) {
	for _, engine := range []string{"unicorn", "dynarmic"} {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			code := e.Alloc(4096, ProtAll)
			// Separate syscall entry points: mmap, madvise. Return the syscall result
			// to also detect premature completion during translation-cache flushing.
			words := []uint32{0xd2801bc8, 0xd4000001, 0xd65f03c0, 0xd503201f, 0xd2801d28, 0xd4000001, 0xd65f03c0}
			b := make([]byte, 4*len(words))
			for i, w := range words {
				binary.LittleEndian.PutUint32(b[i*4:], w)
			}
			if err := e.be.MemWrite(code, b); err != nil {
				t.Fatal(err)
			}
			addr, err := e.CallFunc(code, 0, 8192, 3, 0x22, ^uint64(0), 0)
			if err != nil || int64(addr) < 0 {
				t.Fatalf("mmap %x %v", addr, err)
			}
			data := make([]byte, 8192)
			for i := range data {
				data[i] = 0x5a
			}
			if err := e.be.MemWrite(addr, data); err != nil {
				t.Fatal(err)
			}
			got, err := e.CallFunc(code+16, addr, 1, 4)
			if err != nil || got != 0 {
				t.Fatalf("madvise %x %v", got, err)
			}
			data, err = e.be.MemRead(addr, 8192)
			if err != nil {
				t.Fatal(err)
			}
			for i, v := range data {
				want := byte(0)
				if i >= 4096 {
					want = 0x5a
				}
				if v != want {
					t.Fatalf("byte %d: got %x want %x", i, v, want)
				}
			}
		})
	}
}
