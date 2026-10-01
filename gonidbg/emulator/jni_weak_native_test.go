//go:build unicorn && dynarmic

package emulator

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/dvm"
	"testing"
)

func TestNativeJNIWeakReferences(t *testing.T) {
	testJNIWeakReferences(t, []string{"unicorn", "dynarmic"})
}
func testJNIWeakReferences(t *testing.T, engines []string) {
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
			original := uint64(dvm.NewString(e.vm, "weak"))
			weak := call(226, original)
			if weak == 0 || weak == original || call(232, weak) != 3 {
				t.Fatal("weak reference kind")
			}
			local := call(jniNewLocalRef, weak)
			call(227, weak)
			if call(232, weak) != 0 || call(232, local) != 1 || call(jniIsSameObject, original, local) != 1 {
				t.Fatal("weak deletion affected promoted local")
			}
		})
	}
}
