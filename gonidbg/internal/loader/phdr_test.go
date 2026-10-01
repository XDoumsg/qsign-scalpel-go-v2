package loader

import (
	"debug/elf"
	"testing"
)

func TestMappedPHDRRequiresWholeFileBackedTable(t *testing.T) {
	img := &Image{PHOffset: 0x140, PHEntrySize: 56, ProgramHeaders: make([]elf.ProgHeader, 2), Segments: []Segment{{Off: 0x100, Vaddr: 0x2100, FileSz: 0x100, MemSz: 0x1000}}}
	if a, ok := img.MappedPHDR(); !ok || a != 0x2140 {
		t.Fatalf("addr=%x ok=%v", a, ok)
	}
	img.Segments[0].FileSz = 0x80
	if _, ok := img.MappedPHDR(); ok {
		t.Fatal("accepted table ending in BSS")
	}
	img.PHOffset = ^uint64(0) - 8
	if _, ok := img.MappedPHDR(); ok {
		t.Fatal("accepted overflow")
	}
}
