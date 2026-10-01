package emulator

import (
	"github.com/sisi0318/gonidbg/internal/loader"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestModuleForAddressHonorsLiveSegments(t *testing.T) {
	m := &Module{Name: "libtest.so", Base: 0x10000, Img: &loader.Image{LoadSpan: 0x6000, Segments: []loader.Segment{{Vaddr: 0, MemSz: 0x1000}, {Vaddr: 0x4000, MemSz: 0x101}}}}
	e := &Emulator{mem: memory.NewSpace(), modules: []*Module{m}}
	for _, a := range []uint64{0x10000, 0x14000} {
		if err := e.mem.Map(a, 0x1000, 1, m.Name); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range []uint64{0x10000, 0x10fff, 0x14000, 0x14fff} {
		if e.ModuleForAddress(a) != m {
			t.Fatalf("lost mapped address %x", a)
		}
	}
	for _, a := range []uint64{0xffff, 0x11000, 0x13000, 0x15000} {
		if e.ModuleForAddress(a) != nil {
			t.Fatalf("claimed gap %x", a)
		}
	}
	e.mem.Munmap(0x10000, 0x1000)
	if e.ModuleForAddress(0x10000) != nil {
		t.Fatal("claimed unmapped segment")
	}
	e.mem.Map(0x10000, 0x1000, 3, "mmap-fixed")
	if e.ModuleForAddress(0x10000) != nil {
		t.Fatal("claimed replacement mapping")
	}
}
