//go:build unicorn && dynarmic

package emulator

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/dvm"
	"testing"
)

func TestNativeJNILocalFrames(t *testing.T) { testJNILocalFrames(t, []string{"unicorn", "dynarmic"}) }
func testJNILocalFrames(t *testing.T, engines []string) {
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
			root := uint64(dvm.NewString(e.vm, "kept"))
			if call(19, 8) != 0 {
				t.Fatal("PushLocalFrame")
			}
			local := call(jniNewLocalRef, root)
			global := call(jniNewGlobalRef, local)
			result := call(20, local)
			if result == 0 || result == local {
				t.Fatal("PopLocalFrame must create parent local")
			}
			if call(232, local) != 0 || call(232, result) != 1 || call(232, global) != 2 {
				t.Fatal("frame ref types")
			}
			if call(jniIsSameObject, root, result) != 1 || call(jniIsSameObject, global, result) != 1 {
				t.Fatal("identity not retained")
			}
			call(jniDeleteGlobalRef, global)
			if call(232, root) != 1 || call(232, result) != 1 {
				t.Fatal("global deletion removed locals")
			}
		})
	}
}
