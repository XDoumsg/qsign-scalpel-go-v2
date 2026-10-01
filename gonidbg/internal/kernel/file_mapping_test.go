package kernel

import (
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestFileBackingSurvivesFailedUnmap(t *testing.T) {
	b := &unmapBackend{testBackend: newTestBackend()}
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.fdTable()[7] = &openFile{data: []byte("kept")}
	raw := sysMmap(c, [6]uint64{0, 4096, 3, mapPrivate, 7})
	if raw < 0 {
		t.Fatal(raw)
	}
	a := uint64(raw)
	b.fail = true
	if ret := sysMunmap(c, [6]uint64{a, 4096}); ret != -EINVAL {
		t.Fatal(ret)
	}
	if c.fileBacking(a) == nil {
		t.Fatal("failed unmap removed backing")
	}
	if err := b.MemWrite(a, []byte("DIRT")); err != nil {
		t.Fatal(err)
	}
	if ret := sysMadvise(c, [6]uint64{a, 4096, 4}); ret != 0 {
		t.Fatal(ret)
	}
	got, err := b.MemRead(a, 4)
	if err != nil || string(got) != "kept" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestFileBackingPartialUnmapAndFixedReplacement(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	data := make([]byte, 5*4096)
	for i := range data {
		data[i] = byte(i/4096 + 1)
	}
	c.fdTable()[7] = &openFile{data: data}
	raw := sysMmap(c, [6]uint64{0, 3 * 4096, 3, mapPrivate, 7, 4096})
	if raw < 0 {
		t.Fatal(raw)
	}
	a := uint64(raw)
	if ret := sysMunmap(c, [6]uint64{a + 4096, 4096}); ret != 0 {
		t.Fatal(ret)
	}
	if len(c.fileMappings) != 2 {
		t.Fatalf("backings=%v", c.fileMappings)
	}
	if m := c.fileBacking(a + 8192); m == nil || m.offset != 12288 {
		t.Fatalf("tail=%+v", m)
	}
	if m := c.fileBacking(a + 4096); m != nil {
		t.Fatal("hole retains backing")
	}
	if err := b.MemWrite(a+8192, []byte{99}); err != nil {
		t.Fatal(err)
	}
	if ret := sysMadvise(c, [6]uint64{a + 8192, 1, 4}); ret != 0 {
		t.Fatal(ret)
	}
	got, err := b.MemRead(a+8192, 1)
	if err != nil || got[0] != 4 {
		t.Fatalf("tail bytes=%v err=%v", got, err)
	}
	// Replace the live file head (not the hole) to exercise backing removal.
	if ret := sysMmap(c, [6]uint64{a, 4096, 3, mapPrivate | mapFixed | 0x20}); ret != int64(a) {
		t.Fatal(ret)
	}
	if c.fileBacking(a) != nil {
		t.Fatal("replacement retains file backing")
	}
	if err := b.MemWrite(a, []byte{99}); err != nil {
		t.Fatal(err)
	}
	if ret := sysMadvise(c, [6]uint64{a, 1, 4}); ret != 0 {
		t.Fatal(ret)
	}
	got, err = b.MemRead(a, 1)
	if err != nil || got[0] != 0 {
		t.Fatalf("anonymous bytes=%v err=%v", got, err)
	}
	if ret := sysMunmap(c, [6]uint64{a, 3 * 4096}); ret != 0 {
		t.Fatal(ret)
	}
	if len(c.fileMappings) != 0 {
		t.Fatal("unmapped backing retained")
	}
}
