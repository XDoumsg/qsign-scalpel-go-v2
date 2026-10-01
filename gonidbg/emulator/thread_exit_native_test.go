//go:build unicorn && dynarmic

package emulator

import (
	"encoding/binary"
	"testing"
)

func TestNativeWorkerExit(t *testing.T) { testWorkerExit(t, []string{"unicorn", "dynarmic"}) }
func TestNativeWorkerClearChildTID(t *testing.T) {
	testWorkerClearChildTID(t, []string{"unicorn", "dynarmic"})
}
func testWorkerClearChildTID(t *testing.T, engines []string) {
	for _, engine := range engines {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			code, childTID := e.Alloc(4096, ProtAll), e.Alloc(4096, ProtAll)
			if err := e.be.MemWrite(childTID, []byte{11, 0, 0, 0}); err != nil {
				t.Fatal(err)
			}
			// set_tid_address(x0); exit(0). The worker must clear childTID before stopping.
			words := []uint32{0xd2800c08, 0xd4000001, 0xd2800ba8, 0xd4000001}
			buf := make([]byte, len(words)*4)
			for i, w := range words {
				binary.LittleEndian.PutUint32(buf[i*4:], w)
			}
			if err := e.be.MemWrite(code, buf); err != nil {
				t.Fatal(err)
			}
			f := e.newFiber(code, childTID)
			if err := e.runFiberSlice(f); err != nil {
				t.Fatal(err)
			}
			word, err := e.be.MemRead(childTID, 4)
			if err != nil || binary.LittleEndian.Uint32(word) != 0 || f.clearChildTID != 0 {
				t.Fatalf("word=%x err=%v registered=0x%x", word, err, f.clearChildTID)
			}
		})
	}
}

func testWorkerExit(t *testing.T, engines []string) {
	for _, engine := range engines {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			code := e.Alloc(4096, ProtAll)
			words := []uint32{0xd2800ba8, 0xd4000001, 0xd4200000, 0xd2800540, 0xd65f03c0} // exit( x0 ); brk; mov x0,42; ret
			buf := make([]byte, len(words)*4)
			for i, w := range words {
				binary.LittleEndian.PutUint32(buf[i*4:], w)
			}
			if err := e.be.MemWrite(code, buf); err != nil {
				t.Fatal(err)
			}
			f := e.newFiber(code, 7)
			if err := e.runFiberSlice(f); err != nil {
				t.Fatal(err)
			}
			if f.state != fsDone {
				t.Fatal("worker exit did not terminate worker")
			}
			if exited, _ := e.GuestExited(); exited {
				t.Fatal("worker exit terminated process")
			}
			if got, err := e.CallFunc(code + 12); err != nil || got != 42 {
				t.Fatalf("process after worker exit: %d %v", got, err)
			}
		})
	}
}
