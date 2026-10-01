//go:build unicorn && dynarmic

package emulator

import (
	"encoding/binary"
	"testing"
)

func TestNativeResourceQueryBounds(t *testing.T) {
	testResourceQueryBounds(t, []string{"unicorn", "dynarmic"})
}
func testResourceQueryBounds(t *testing.T, engines []string) {
	for _, engine := range engines {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			code := e.Alloc(4096, ProtAll)
			out := e.Alloc(4096, ProtRead|ProtWrite)
			var b [12]byte
			for i, w := range []uint32{0xaa0603e8, 0xd4000001, 0xd65f03c0} {
				binary.LittleEndian.PutUint32(b[i*4:], w)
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
			if got := call(261, 0, 7, 0, out); got != 0 {
				t.Fatalf("prlimit=%d", got)
			}
			data, err := e.be.MemRead(out, 16)
			if err != nil || binary.LittleEndian.Uint64(data) != 1024 || binary.LittleEndian.Uint64(data[8:]) != 4096 {
				t.Fatalf("nofile %x %v", data, err)
			}
			if got := call(261, 0, 99, 0, out); got != -22 {
				t.Fatalf("invalid resource=%d", got)
			}
			if got := call(261, 0x7fffffff, 7, 0, out); got != -3 {
				t.Fatalf("unknown pid=%d", got)
			}
			if got := call(17, out, 4096); got != 2 {
				t.Fatalf("getcwd=%d", got)
			}
			cwd, err := e.be.MemRead(out, 2)
			if err != nil || string(cwd) != "/\x00" {
				t.Fatalf("cwd=%x err=%v", cwd, err)
			}
			if err := e.be.MemProtect(out, 4096, ProtRead); err != nil {
				t.Fatal(err)
			}
			if err := e.mem.Protect(out, 4096, ProtRead); err != nil {
				t.Fatal(err)
			}
			if got := call(261, 0, 7, 0, out); got != -14 {
				t.Fatalf("prlimit readonly=%d", got)
			}
			if got := call(17, out, 4096); got != -14 {
				t.Fatalf("getcwd readonly=%d", got)
			}
		})
	}
}
