package emulator

import (
	"bytes"
	"github.com/sisi0318/gonidbg/dvm"
	"testing"
)

func TestJNIArrayPinReadPermissions(t *testing.T) {
	for _, hole := range []bool{false, true} {
		e, b, call := byteElementsDispatcher()
		data := make([]byte, 4097)
		ref := uint64(dvm.NewByteArray(e.vm, data))
		p := call(jniGetByteArrayElements, ref, 0)
		if p == 0 {
			t.Fatal("pin")
		}
		copy(b.regions[p], bytes.Repeat([]byte{9}, 4097))
		if hole {
			e.mem.Munmap(p+4096, 4096)
		} else {
			if err := e.mem.Protect(p+4096, 4096, ProtWrite); err != nil {
				t.Fatal(err)
			}
		}
		reads := b.reads
		call(jniRelByteArrayElements, ref, p, 1)
		if !e.vm.ExceptionCheck() || b.reads != reads || data[0] != 0 || len(e.arrayPins) != 1 {
			t.Fatal("partial/unreadable commit copied or released")
		}
		e.vm.ExceptionClear()
		call(jniRelByteArrayElements, ref, p, 2)
		if len(e.arrayPins) != 0 || b.reads != reads {
			t.Fatal("abort must not require reads")
		}
	}
}
