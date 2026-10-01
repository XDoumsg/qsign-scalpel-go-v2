package kernel

import (
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestMadviseRangeErrors(t *testing.T) {
	c := &Context{Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, 0, "mmap")
	c.Mem.Map(0x2000, 4096, 1, "mmap")
	c.Mem.Map(0x4000, 4096, 1, "mmap")
	for _, tc := range []struct {
		name string
		a    [6]uint64
		want int64
	}{
		{"none protection", [6]uint64{0x1000, 1, 0}, 0},
		{"adjacent rounded", [6]uint64{0x1000, 4097, 2}, 0},
		{"hole", [6]uint64{0x1000, 12288, 3}, -12},
		{"unmapped", [6]uint64{0x5000, 1, 0}, -12},
		{"empty unmapped", [6]uint64{0x5000, 0, 0}, 0},
		{"rounding overflow", [6]uint64{0x1000, ^uint64(0), 0}, -EINVAL},
		{"address overflow", [6]uint64{^uint64(4095), 4096, 0}, -12},
		{"invalid advice five", [6]uint64{0x1000, 4096, 5}, -EINVAL},
		{"invalid empty advice", [6]uint64{0x1000, 0, 5}, -EINVAL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := sysMadvise(c, tc.a); got != tc.want {
				t.Fatalf("got=%d want=%d", got, tc.want)
			}
		})
	}
}

func TestDontneedAnonymousContentsAndProtectionSplit(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	a := sysMmap(c, [6]uint64{0, 12288, 3, mapPrivate | 0x20})
	if a < 0 {
		t.Fatal(a)
	}
	addr := uint64(a)
	data := make([]byte, 12288)
	for i := range data {
		data[i] = 0x5a
	}
	if err := b.MemWrite(addr, data); err != nil {
		t.Fatal(err)
	}
	if err := c.Mem.Protect(addr+4096, 4096, 0); err != nil {
		t.Fatal(err)
	}
	if got := sysMadvise(c, [6]uint64{addr, 4097, 4}); got != 0 {
		t.Fatal(got)
	}
	got, err := b.MemRead(addr, 12288)
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range got {
		want := byte(0)
		if i >= 8192 {
			want = 0x5a
		}
		if v != want {
			t.Fatalf("byte %d=%x", i, v)
		}
	}
	r, _ := c.Mem.Find(addr + 4096)
	if r.Prot != 0 {
		t.Fatal("changed protections")
	}
	c.fdTable()[7] = &openFile{data: []byte("file")}
	file := sysMmap(c, [6]uint64{0, 4096, 3, mapPrivate, 7})
	if file < 0 {
		t.Fatal(file)
	}
	if err := b.MemWrite(uint64(file), []byte("DIRT")); err != nil {
		t.Fatal(err)
	}
	delete(c.fdTable(), 7)
	c.fdTable()[7] = &openFile{data: []byte("other")}
	if got := sysMadvise(c, [6]uint64{uint64(file), 4096, 4}); got != 0 {
		t.Fatal(got)
	}
	bytes, err := b.MemRead(uint64(file), 4)
	if err != nil || string(bytes) != "file" {
		t.Fatalf("file bytes %q %v", bytes, err)
	}
}
