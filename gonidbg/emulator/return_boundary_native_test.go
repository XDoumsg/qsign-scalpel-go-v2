//go:build unicorn && dynarmic

package emulator

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/emu"
	"testing"
)

func TestNativeReturnBoundaryAndFaultRecovery(t *testing.T) {
	for _, engine := range []string{"unicorn", "dynarmic"} {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			code := e.Alloc(4096, ProtAll)
			// mov x0,#42; ret; br x0
			words := []uint32{0xd2800540, 0xd65f03c0, 0xd61f0000}
			data := make([]byte, 12)
			for i, w := range words {
				binary.LittleEndian.PutUint32(data[4*i:], w)
			}
			if err := e.be.MemWrite(code, data); err != nil {
				t.Fatal(err)
			}
			for iteration := 0; iteration < 2; iteration++ {
				got, err := e.CallFunc(code)
				if err != nil || got != 42 {
					t.Fatalf("return %d %v", got, err)
				}
				pc, err := e.be.RegRead(emu.RegPC)
				if err != nil || pc != sentinel {
					t.Fatalf("return PC=%x %v", pc, err)
				}
				if _, err := e.CallFunc(code+8, 0xdead0000); err == nil {
					t.Fatal("unmapped branch incorrectly returned")
				}
				pc, err = e.be.RegRead(emu.RegPC)
				if err != nil || pc == sentinel {
					t.Fatalf("fault PC masked as return %x %v", pc, err)
				}
			}
			got, err := e.CallFunc(code)
			if err != nil || got != 42 {
				t.Fatalf("post-fault return %d %v", got, err)
			}
		})
	}
}
