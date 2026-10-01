//go:build unicorn && dynarmic

package emulator

import (
	"bytes"
	"encoding/binary"
	"github.com/sisi0318/gonidbg/dvm"
	"testing"
)

func TestNativeJNIByteArrayRegions(t *testing.T) {
	testJNIByteArrayRegions(t, []string{"unicorn", "dynarmic"})
}
func testJNIByteArrayRegions(t *testing.T, engines []string) {
	for _, engine := range engines {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			env := e.JNIEnv()
			ptr := func(a uint64) uint64 {
				b, err := e.be.MemRead(a, 8)
				if err != nil {
					t.Fatal(err)
				}
				return binary.LittleEndian.Uint64(b)
			}
			table := ptr(env)
			call := func(slot int, args ...uint64) uint64 {
				v, err := e.CallFunc(ptr(table+uint64(slot)*8), append([]uint64{env}, args...)...)
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			array := uint64(dvm.NewByteArray(e.vm, []byte{1, 2, 3, 4}))
			out := e.Alloc(4096, ProtRead|ProtWrite)
			before := bytes.Repeat([]byte{0xaa}, 16)
			if err := e.be.MemWrite(out, before); err != nil {
				t.Fatal(err)
			}
			call(jniGetByteArrayRegion, array, 1, 2, out+4)
			got, err := e.be.MemRead(out, 16)
			if err != nil {
				t.Fatal(err)
			}
			want := append([]byte(nil), before...)
			copy(want[4:], []byte{2, 3})
			if !bytes.Equal(got, want) {
				t.Fatalf("region %x", got)
			}
			call(jniSetByteArrayRegion, array, 0, 2, out+4)
			if call(jniExceptionCheck) != 0 {
				t.Fatal("valid region threw")
			}
			data := e.vm.Deref(dvm.Ref(array)).Value.([]byte)
			if !bytes.Equal(data, []byte{2, 3, 3, 4}) {
				t.Fatal(data)
			}
			for _, slot := range []int{jniGetByteArrayRegion, jniSetByteArrayRegion} {
				call(slot, array, 0, ^uint64(0), out)
				if call(jniExceptionCheck) != 1 {
					t.Fatal("missing negative length exception")
				}
				call(jniExceptionClear)
				got, err = e.be.MemRead(out, 16)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatal("invalid region changed output")
				}
				if !bytes.Equal(data, []byte{2, 3, 3, 4}) {
					t.Fatal("invalid region changed array")
				}
				call(slot, array, 4, 0, 0)
				if call(jniExceptionCheck) != 0 {
					t.Fatal("empty region threw")
				}
			}
		})
	}
}
