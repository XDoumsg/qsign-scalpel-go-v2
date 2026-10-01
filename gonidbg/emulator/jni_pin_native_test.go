//go:build unicorn && dynarmic

package emulator

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/dvm"
	"testing"
)

func TestNativeJNIArrayCommit(t *testing.T) { testJNIArrayCommit(t, []string{"unicorn", "dynarmic"}) }
func testJNIArrayCommit(t *testing.T, engines []string) {
	for _, engine := range engines {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			ptr := func(a uint64) uint64 {
				b, err := e.be.MemRead(a, 8)
				if err != nil {
					t.Fatal(err)
				}
				return binary.LittleEndian.Uint64(b)
			}
			env := e.JNIEnv()
			table := ptr(env)
			call := func(slot int, args ...uint64) uint64 {
				r, err := e.CallFunc(ptr(table+uint64(slot)*8), append([]uint64{env}, args...)...)
				if err != nil {
					t.Fatal(err)
				}
				return r
			}
			ref := dvm.NewByteArray(e.vm, []byte{1, 2})
			obj := e.vm.Deref(ref)
			p := call(jniGetByteArrayElements, uint64(ref), 0)
			if p == 0 {
				t.Fatal("no pin")
			}
			if err := e.be.MemWrite(p, []byte{3, 4}); err != nil {
				t.Fatal(err)
			}
			call(jniRelByteArrayElements, uint64(ref), p, 1)
			if obj.Value.([]byte)[0] != 3 {
				t.Fatal("commit did not copy")
			}
			if _, ok := e.arrayPins[p]; !ok {
				t.Fatal("commit released pin")
			}
			if err := e.be.MemWrite(p, []byte{9, 9}); err != nil {
				t.Fatal(err)
			}
			if err := e.be.MemProtect(p, 4096, 0); err != nil {
				t.Fatal(err)
			}
			if err := e.mem.Protect(p, 4096, 0); err != nil {
				t.Fatal(err)
			}
			call(jniRelByteArrayElements, uint64(ref), p, 1)
			if call(jniExceptionCheck) != 1 || obj.Value.([]byte)[0] != 3 {
				t.Fatal("unreadable commit accepted")
			}
			call(jniExceptionClear)
			call(jniRelByteArrayElements, uint64(ref), p, 2)
			if obj.Value.([]byte)[0] != 3 {
				t.Fatal("abort copied data")
			}
			if _, ok := e.arrayPins[p]; ok {
				t.Fatal("abort retained pin")
			}
		})
	}
}
