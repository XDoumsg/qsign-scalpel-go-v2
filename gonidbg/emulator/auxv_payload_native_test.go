//go:build unicorn && dynarmic

package emulator

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestNativeAuxvPayload(t *testing.T) { testAuxvPayload(t, []string{"unicorn", "dynarmic"}) }
func testAuxvPayload(t *testing.T, engines []string) {
	for _, engine := range engines {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			if e.atRandom == 0 {
				t.Fatal("missing AT_RANDOM")
			}
			data, err := e.be.MemRead(e.atRandom, 16)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(data, make([]byte, 16)) {
				t.Fatal("AT_RANDOM payload all zero")
			}
			code := e.Alloc(4096, ProtAll)
			if err := e.be.MemWrite(code, []byte{0, 0, 0x40, 0xf9, 0xc0, 3, 0x5f, 0xd6}); err != nil {
				t.Fatal(err)
			}
			for i := uint64(0); i < 16; i += 8 {
				got, err := e.CallFunc(code, e.atRandom+i)
				if err != nil || got != binary.LittleEndian.Uint64(data[i:i+8]) {
					t.Fatalf("AT_RANDOM +%d guest=%x host=%x err=%v", i, got, data[i:i+8], err)
				}
			}
		})
	}
}
