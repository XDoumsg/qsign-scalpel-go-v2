package loader

import (
	"debug/elf"
	"testing"
)

func TestD05MappedPHDRRejectsVirtualEndOverflow(t *testing.T) {
	img := &Image{PHOffset: 0, PHEntrySize: 56, ProgramHeaders: make([]elf.ProgHeader, 1), Segments: []Segment{{Vaddr: ^uint64(0) - 31, FileSz: 56, MemSz: 56}}}
	if a, ok := img.MappedPHDR(); ok {
		t.Fatalf("accepted overflowing virtual table at %x", a)
	}
	img.Segments = append(img.Segments, Segment{Vaddr: 0x2000, FileSz: 56, MemSz: 56})
	if a, ok := img.MappedPHDR(); !ok || a != 0x2000 {
		t.Fatalf("did not select valid segment: %x %v", a, ok)
	}
}
