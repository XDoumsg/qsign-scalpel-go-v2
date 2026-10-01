//go:build unicorn && dynarmic

package emulator

import (
	"bytes"
	"encoding/binary"
	"github.com/sisi0318/gonidbg/dvm"
	"testing"
)

func TestNativeJNIStringPin(t *testing.T) { testJNIStringPin(t, []string{"unicorn", "dynarmic"}) }
func testJNIStringPin(t *testing.T, engines []string) {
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
			ref := uint64(dvm.NewString(e.vm, "a\x00中"))
			alias := call(jniNewLocalRef, ref)
			copyFlag := e.Alloc(4096, ProtRead)
			if got := call(jniGetStringUTFChars, ref, copyFlag); got != 0 || call(jniExceptionCheck) != 1 {
				t.Fatal("readonly isCopy accepted")
			}
			call(jniExceptionClear)
			if len(e.stringUTFPins) != 0 {
				t.Fatal("invalid isCopy allocated pin")
			}
			p := call(jniGetStringUTFChars, ref, 0)
			if p == 0 {
				t.Fatal("missing UTF buffer")
			}
			want := append(encodeModifiedUTF8("a\x00中"), 0)
			got, err := e.be.MemRead(p, uint64(len(want)))
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("UTF bytes %x %v", got, err)
			}
			call(jniDeleteLocalRef, ref)
			call(jniReleaseStringUTFChrs, alias, p)
			if _, ok := e.mem.Find(p); ok {
				t.Fatal("released UTF mapping retained")
			}
			if call(232, alias) != 1 {
				t.Fatal("release removed caller alias")
			}
		})
	}
}
