//go:build unicorn && dynarmic

package emulator

import (
	"encoding/binary"
	"testing"
)

func TestNativeStatWritableOverlay(t *testing.T) {
	testStatWritableOverlay(t, []string{"unicorn", "dynarmic"})
}
func testStatWritableOverlay(t *testing.T, engines []string) {
	for _, engine := range engines {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			const path = "/data/local/stat-overlay-native.bin"
			e.fs.SetFallback(func(p string) ([]byte, bool, error) {
				if p == path {
					return make([]byte, 8192), true, nil
				}
				return nil, false, nil
			})
			code := e.Alloc(4096, ProtAll)
			var b [12]byte
			for i, w := range []uint32{0xaa0603e8, 0xd4000001, 0xd65f03c0} {
				binary.LittleEndian.PutUint32(b[4*i:], w)
			}
			if err := e.be.MemWrite(code, b[:]); err != nil {
				t.Fatal(err)
			}
			call := func(n uint64, args ...uint64) int64 {
				a := make([]uint64, 7)
				copy(a, args)
				a[6] = n
				v, err := e.CallFunc(code, a...)
				if err != nil {
					t.Fatal(err)
				}
				return int64(v)
			}
			p := e.WriteCStringAlloc(path)
			out := e.Alloc(4096, ProtRead|ProtWrite)
			fd := call(56, ^uint64(99), p, 0x202, 0)
			if fd < 0 {
				t.Fatal(fd)
			}
			if n := call(64, uint64(fd), p, 7); n != 7 {
				t.Fatalf("write=%d", n)
			}
			for _, tc := range []struct {
				num    uint64
				args   []uint64
				offset uint64
			}{{80, []uint64{uint64(fd), out}, 48}, {79, []uint64{^uint64(99), p, out, 0}, 48}, {291, []uint64{^uint64(99), p, 0, 0x7ff, out}, 40}} {
				if rc := call(tc.num, tc.args...); rc != 0 {
					t.Fatalf("stat %d=%d", tc.num, rc)
				}
				data, err := e.be.MemRead(out+tc.offset, 8)
				if err != nil {
					t.Fatal(err)
				}
				if got := binary.LittleEndian.Uint64(data); got != 7 {
					t.Fatalf("stat %d size=%d", tc.num, got)
				}
			}
		})
	}
}
