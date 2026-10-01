//go:build unicorn && dynarmic

package emulator

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

func TestNativeFileMmapProcMaps(t *testing.T) {
	testFileMmapProcMaps(t, []string{"unicorn", "dynarmic"})
}

func testFileMmapProcMaps(t *testing.T, engines []string) {
	for _, engine := range engines {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			const path = "/data/local/maps-test.bin"
			e.fs.SetFallback(func(p string) ([]byte, bool, error) {
				if p == path {
					return make([]byte, 16384), true, nil
				}
				return nil, false, nil
			})
			code := e.Alloc(4096, ProtAll)
			b := make([]byte, 12)
			for i, w := range []uint32{0xaa0603e8, 0xd4000001, 0xd65f03c0} {
				binary.LittleEndian.PutUint32(b[4*i:], w)
			}
			if err := e.be.MemWrite(code, b); err != nil {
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
			p := e.Alloc(4096, ProtRead|ProtWrite)
			if err := e.be.MemWrite(p, append([]byte(path), 0)); err != nil {
				t.Fatal(err)
			}
			fd := call(56, ^uint64(99), p, 0, 0)
			if fd < 0 {
				t.Fatal(fd)
			}
			if v := call(80, uint64(fd), p+1024); v != 0 {
				t.Fatal(v)
			}
			stat, err := e.be.MemRead(p+1024, 128)
			if err != nil {
				t.Fatal(err)
			}
			inode := binary.LittleEndian.Uint64(stat[8:])
			raw := call(222, 0, 12288, 3, 2, uint64(fd), 4096)
			if raw < 0 {
				t.Fatal(raw)
			}
			a := uint64(raw)
			before := e.ProcMaps()
			// Only the sharing bits decide validity now: MAP_SHARED (1) and
			// MAP_SHARED_VALIDATE (3) are supported, so an invalid type is one
			// with neither MAP_SHARED nor MAP_PRIVATE set. Whatever the high
			// type bits say, the mapping must be refused without disturbing the
			// existing one.
			// Only the low two sharing bits decide validity: MAP_SHARED (1) and
			// MAP_SHARED_VALIDATE (3) are now supported, so an invalid type is
			// one with neither MAP_SHARED nor MAP_PRIVATE set. Every value below
			// has those bits clear; the varying high bits make sure the rest of
			// the flags word cannot smuggle a mapping through.
			for _, kind := range []uint64{0, 4, 8, 12, 16, 20} {
				if v := call(222, a, 4096, 1, 0x10|kind, uint64(fd), 0); v != -22 {
					t.Fatalf("unsupported type %x: %d", kind, v)
				}
				if e.ProcMaps() != before {
					t.Fatal("rejected fixed mmap changed maps")
				}
			}
			if v := call(57, uint64(fd)); v != 0 {
				t.Fatal(v)
			}
			if v := call(226, a+4096, 4096, 1); v != 0 {
				t.Fatal(v)
			}
			maps, err := e.fs.Read("/proc/self/maps")
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{
				fmt.Sprintf("%08x-%08x rw-p 00001000 00:00 %d %s", a, a+4096, inode, path),
				fmt.Sprintf("%08x-%08x r--p 00002000 00:00 %d %s", a+4096, a+8192, inode, path),
				fmt.Sprintf("%08x-%08x rw-p 00003000 00:00 %d %s", a+8192, a+12288, inode, path),
			} {
				if !strings.Contains(string(maps), want) {
					t.Fatalf("missing %q in %s", want, maps)
				}
			}
			if v := call(215, a+4096, 4096); v != 0 {
				t.Fatal(v)
			}
			maps, err = e.fs.Read("/proc/self/maps")
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(maps), fmt.Sprintf("%08x-%08x", a+4096, a+8192)) {
				t.Fatal("unmapped page still listed")
			}
			if v := call(222, a, 4096, 3, 0x32, ^uint64(0), 0); v != int64(a) {
				t.Fatal(v)
			}
			maps, err = e.fs.Read("/proc/self/maps")
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(string(maps), "\n") {
				if strings.HasPrefix(line, fmt.Sprintf("%08x-", a)) && strings.Contains(line, path) {
					t.Fatal("anonymous replacement kept filename")
				}
			}
		})
	}
}
