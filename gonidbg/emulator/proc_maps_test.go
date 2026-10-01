package emulator

import (
	"github.com/sisi0318/gonidbg/internal/loader"
	"github.com/sisi0318/gonidbg/internal/memory"
	"strings"
	"testing"
)

func TestProcMapsTracksProtectAndUnmap(t *testing.T) {
	m := &Module{Name: "libtest.so", GuestPath: "/system/lib64/libtest.so", Base: 0x10000, Img: &loader.Image{Segments: []loader.Segment{{Vaddr: 0x2000, Off: 0x1000, MemSz: 0x3000}}}}
	e := &Emulator{mem: memory.NewSpace(), modules: []*Module{m}}
	e.mem.Map(0x12000, 0x3000, 5, m.Name)
	e.mem.Protect(0x13000, 4096, 1)
	text := e.ProcMaps()
	if !strings.Contains(text, "00013000-00014000 r--p 00002000 00:00 0 /system/lib64/libtest.so") {
		t.Fatal(text)
	}
	e.mem.Munmap(0x13000, 4096)
	if strings.Contains(e.ProcMaps(), "00013000-") {
		t.Fatal("stale maps")
	}
}
