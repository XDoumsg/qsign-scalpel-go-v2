package kernel

import (
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestFileMappingMetadataTracksSplits(t *testing.T) {
	c := &Context{B: newTestBackend(), Mem: memory.NewSpace()}
	c.fdTable()[7] = &openFile{path: "/data/local/test.bin", data: make([]byte, 16384)}
	raw := sysMmap(c, [6]uint64{0, 12288, 3, mapPrivate, 7, 4096})
	if raw < 0 {
		t.Fatal(raw)
	}
	a := uint64(raw)
	if ret := sysMprotect(c, [6]uint64{a + 4096, 4096, 1}); ret != 0 {
		t.Fatal(ret)
	}
	check := func(addr, offset uint64) {
		t.Helper()
		path, off, ok := c.FileMappingAt(addr)
		if !ok || path != "/data/local/test.bin" || off != offset {
			t.Fatalf("%q %x %v", path, off, ok)
		}
	}
	check(a, 4096)
	check(a+4096, 8192)
	check(a+8192, 12288)
	if ret := sysMunmap(c, [6]uint64{a + 4096, 4096}); ret != 0 {
		t.Fatal(ret)
	}
	if _, _, ok := c.FileMappingAt(a + 4096); ok {
		t.Fatal("hole retains metadata")
	}
	check(a+8192, 12288)
	if ret := sysMmap(c, [6]uint64{a, 4096, 3, mapPrivate | mapFixed | 0x20}); ret != int64(a) {
		t.Fatal(ret)
	}
	if _, _, ok := c.FileMappingAt(a); ok {
		t.Fatal("anonymous replacement retains file identity")
	}
}
