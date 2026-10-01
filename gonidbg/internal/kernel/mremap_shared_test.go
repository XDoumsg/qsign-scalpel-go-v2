package kernel

import (
	"testing"

	"github.com/sisi0318/gonidbg/internal/memory"
)

// mremap on a MAP_SHARED region is not implemented; the objective pairs D04 with
// D16, where the table still lists "其余mremap类型待补", so the intersection needs
// a pinned boundary rather than an assumption.
//
// The requirement is that it REFUSES clearly. A MAP_SHARED region must never be
// silently treated as private: that would hand the guest a private copy while it
// believes the mapping is shared, so writes would stop reaching the file and stop
// being visible through the other mapping. ENOSYS is the honest answer; a
// successful private-style move would be a fabricated result.
func TestMremapOnSharedRegionRefusesRatherThanForks(t *testing.T) {
	b := newAliasTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.fdTable()[7] = &openFile{data: []byte("HELLO-SHARED-FILE")}

	first := sysMmap(c, [6]uint64{0, 8192, 3, mapShared, 7})
	if first < 0 {
		t.Fatalf("shared mmap: %d", first)
	}
	addr := uint64(first)

	// Sanity: the region really is shared-backed before we test mremap on it.
	if len(b.bufs) != 1 {
		t.Fatalf("expected one shared buffer, got %d", len(b.bufs))
	}

	for _, tc := range []struct {
		name string
		args [6]uint64
	}{
		{"shrink", [6]uint64{addr, 8192, 4096, 0, 0, 0}},
		{"grow MREMAP_MAYMOVE", [6]uint64{addr, 8192, 16384, 1, 0, 0}},
		{"same size", [6]uint64{addr, 8192, 8192, 0, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := sysMremap(c, tc.args)
			if got >= 0 {
				t.Fatalf("mremap(shared, %s) = %d, want a refusal: "+
					"a shared region must not be silently forked into a private copy", tc.name, got)
			}
			if got != -ENOSYS && got != -EINVAL {
				t.Fatalf("mremap(shared, %s) = %d, want -ENOSYS(%d) or -EINVAL(%d)",
					tc.name, got, -ENOSYS, -EINVAL)
			}
		})
	}

	// And the refusal must not have damaged the shared mapping: both mappings
	// still see the same bytes through the same buffer.
	second := sysMmap(c, [6]uint64{0, 8192, 3, mapShared, 7})
	if second < 0 {
		t.Fatalf("second shared mmap after refused mremap: %d", second)
	}
	if len(b.bufs) != 1 {
		t.Fatalf("refused mremap disturbed the shared buffer count: %d", len(b.bufs))
	}
	got, err := b.MemRead(uint64(second), 10)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "HELLO-SHAR" {
		t.Fatalf("after refused mremap, second mapping reads %q, want %q", got, "HELLO-SHAR")
	}
}

// A MAP_SHARED region must not be reachable by the private-file mremap path,
// which would content-copy and thereby break sharing. This pins the refusal to
// the shared case specifically.
func TestMremapSharedIsNotHandledByPrivatePath(t *testing.T) {
	b := newAliasTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.fdTable()[7] = &openFile{data: []byte("HELLO-SHARED-FILE")}

	shared := sysMmap(c, [6]uint64{0, 4096, 3, mapShared, 7})
	if shared < 0 {
		t.Fatalf("shared mmap: %d", shared)
	}
	if mr := sysMremap(c, [6]uint64{uint64(shared), 4096, 8192, 1, 0, 0}); mr >= 0 {
		t.Fatalf("shared region was mremapped via a non-shared path: %d", mr)
	}
	// fileBacking tracks private-file mappings only, so a shared region must not
	// appear there; if it did, mremap would have taken the private content-copy
	// path and silently unshared the mapping.
	if m := c.fileBacking(uint64(shared)); m != nil {
		t.Fatalf("shared mapping is registered as a private file backing %+v: "+
			"mremap would fork it instead of sharing", m)
	}
}
