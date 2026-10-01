//go:build unicorn && dynarmic

package emulator

import (
	"encoding/binary"
	"testing"
)

func TestNativeSignalMaskInheritance(t *testing.T) {
	testSignalMaskInheritance(t, []string{"unicorn", "dynarmic"})
}
func testSignalMaskInheritance(t *testing.T, engines []string) {
	for _, engine := range engines {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			code := e.Alloc(4096, ProtAll)
			data := e.Alloc(4096, ProtRead|ProtWrite)
			// setmask: x1=input; x0=SIG_SETMASK; x2=NULL; x3=8; syscall135; ret.
			// query: x2=output; x0=0; x1=NULL; x3=8; syscall135; ret.
			words := []uint32{0xaa0003e1, 0xd2800040, 0xd2800002, 0xd2800103, 0xd28010e8, 0xd4000001, 0xd65f03c0,
				0xaa0003e2, 0xd2800000, 0xd2800001, 0xd2800103, 0xd28010e8, 0xd4000001, 0xd65f03c0}
			buf := make([]byte, len(words)*4)
			for i, w := range words {
				binary.LittleEndian.PutUint32(buf[i*4:], w)
			}
			if err := e.be.MemWrite(code, buf); err != nil {
				t.Fatal(err)
			}
			set := func(mask uint64) {
				t.Helper()
				var b [8]byte
				binary.LittleEndian.PutUint64(b[:], mask)
				if err := e.be.MemWrite(data, b[:]); err != nil {
					t.Fatal(err)
				}
				if ret, err := e.CallFunc(code, data); err != nil || ret != 0 {
					t.Fatalf("set: %d %v", ret, err)
				}
			}
			set(0x24)
			f := e.newFiber(code+28, data+16)
			set(0x40)
			if err := e.runFiberSlice(f); err != nil {
				t.Fatal(err)
			}
			if f.state != fsDone {
				t.Fatal("child did not finish")
			}
			b, err := e.be.MemRead(data+16, 8)
			if err != nil || binary.LittleEndian.Uint64(b) != 0x24 {
				t.Fatalf("child inherited mask: %x %v", b, err)
			}
			if ret, err := e.CallFunc(code+28, data+24); err != nil || ret != 0 {
				t.Fatalf("query: %d %v", ret, err)
			}
			b, err = e.be.MemRead(data+24, 8)
			if err != nil || binary.LittleEndian.Uint64(b) != 0x40 {
				t.Fatalf("parent mask: %x %v", b, err)
			}
		})
	}
}
