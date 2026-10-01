//go:build unicorn && dynarmic

package emulator

import (
	"bytes"
	"encoding/binary"
	"github.com/sisi0318/gonidbg/dvm"
	"testing"
)

func TestNativeJNIStringRegions(t *testing.T) {
	testJNIStringRegions(t, []string{"unicorn", "dynarmic"})
}

func testJNIStringRegions(t *testing.T, engines []string) {
	for _, engine := range engines {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			env := e.JNIEnv()
			readPtr := func(a uint64) uint64 {
				b, err := e.be.MemRead(a, 8)
				if err != nil {
					t.Fatal(err)
				}
				return binary.LittleEndian.Uint64(b)
			}
			table := readPtr(env)
			call := func(slot int, args ...uint64) uint64 {
				v, err := e.CallFunc(readPtr(table+uint64(slot)*8), append([]uint64{env}, args...)...)
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			str := uint64(dvm.NewString(e.vm, "A\x00😀Z"))
			out := e.Alloc(4096, ProtRead|ProtWrite)
			for _, tc := range []struct {
				slot          int
				start, length uint64
				want          []byte
			}{
				{220, 2, 1, []byte{0x3d, 0xd8}},
				{221, 1, 3, []byte{0xc0, 0x80, 0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80}},
			} {
				if err := e.be.MemWrite(out, bytes.Repeat([]byte{0xaa}, 32)); err != nil {
					t.Fatal(err)
				}
				call(tc.slot, str, tc.start, tc.length, out+4)
				got, err := e.be.MemRead(out, 32)
				if err != nil {
					t.Fatal(err)
				}
				want := bytes.Repeat([]byte{0xaa}, 32)
				copy(want[4:], tc.want)
				if !bytes.Equal(got, want) {
					t.Fatalf("slot %d: %x", tc.slot, got)
				}
				if call(jniExceptionCheck) != 0 {
					t.Fatal("unexpected exception")
				}
			}
			call(221, str, 0, ^uint64(0), out)
			if call(jniExceptionCheck) != 1 {
				t.Fatal("missing bounds exception")
			}
			call(jniExceptionClear)
			if call(jniExceptionCheck) != 0 {
				t.Fatal("exception not cleared")
			}
		})
	}
}
