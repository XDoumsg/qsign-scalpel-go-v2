package kernel

import (
	"testing"

	"github.com/sisi0318/gonidbg/internal/memory"
)

// Maps using an invalid sharing mode must be refused without disturbing an
// existing MAP_FIXED target. MAP_SHARED (0x1) and MAP_SHARED_VALIDATE (0x3) are
// supported now and are covered by file_mapping_shared_test.go; what remains
// invalid here is a type with a bit pattern outside the defined sharing modes
// (0x4, 0x8, 0xc set bits that are not MAP_SHARED/MAP_PRIVATE) or none at all.
func TestMmapUnsupportedSharingTypesPreserveFixedMapping(t *testing.T) {
	// Only the two sharing bits decide validity, so an invalid type means the
	// sharing bits are 0: the plain word, plus the high type bits callers use
	// (MAP_GROWSDOWN, MAP_DENYWRITE, ...) with no MAP_PRIVATE/MAP_SHARED set.
	for _, mappingType := range []uint64{0, 0x100, 0x800, 0x2000, 0x4000, 0x8000} {
		for _, anonymous := range []uint64{0, 0x20} {
			c := &Context{B: newTestBackend(), Mem: memory.NewSpace()}
			c.fdTable()[7] = &openFile{path: "/original", data: []byte("original")}
			addr := sysMmap(c, [6]uint64{0, 4096, 3, mapPrivate, 7})
			if addr < 0 {
				t.Fatal(addr)
			}
			got := sysMmap(c, [6]uint64{uint64(addr), 4096, 1, mappingType | anonymous | mapFixed, 7})
			if got != -EINVAL {
				t.Fatalf("type=%#x anonymous=%#x: got %d", mappingType, anonymous, got)
			}
			if path, offset, ok := c.FileMappingAt(uint64(addr)); !ok || path != "/original" || offset != 0 {
				t.Fatalf("unsupported mapping changed backing: %q %x %v", path, offset, ok)
			}
			if r, ok := c.Mem.Find(uint64(addr)); !ok || r.Prot != 3 || r.Size != 4096 {
				t.Fatalf("unsupported mapping changed region: %+v %v", r, ok)
			}
			data, err := c.B.MemRead(uint64(addr), 8)
			if err != nil || string(data) != "original" {
				t.Fatalf("unsupported mapping changed bytes: %q %v", data, err)
			}
		}
	}
}

// Anonymous MAP_SHARED has no file to write back to. The alias machinery could
// back it, but nothing here needs that, so it is refused rather than silently
// degraded to a private mapping that would not be shared.
func TestAnonymousSharedIsRefused(t *testing.T) {
	c := &Context{B: newTestBackend(), Mem: memory.NewSpace()}
	if got := sysMmap(c, [6]uint64{0, 4096, 3, mapShared | 0x20, 0}); got != -EINVAL {
		t.Fatalf("anonymous MAP_SHARED returned %d, want -EINVAL", got)
	}
}
