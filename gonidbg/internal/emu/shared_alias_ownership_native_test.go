//go:build (unicorn || dynarmic || hypervisor) && cgo

package emu

import "testing"

// newAliasTestBackend returns a backend for whichever engine is compiled in,
// so the ownership test exercises both without duplicating its body.
func newAliasTestBackend(t *testing.T) (Backend, AliasBackend, error) {
	t.Helper()
	b, err := newBackendForAliasTest()
	if err != nil {
		return nil, nil, err
	}
	alias, ok := interface{}(b).(AliasBackend)
	if !ok {
		_ = b.Close()
		t.Fatalf("backend %T does not implement AliasBackend", b)
	}
	return b, alias, nil
}

// Freeing a shared page when the FIRST of several mappings unmaps is invisible
// to a plain read: freed bytes usually still hold the right values until
// something reuses them. This test forces reuse by churning the allocator after
// the unmap. Under the buggy model the churn overwrites the surviving mapping.
func TestSharedAliasSurvivesAllocatorReuseNative(t *testing.T) {
	b, alias, err := newAliasTestBackend(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })

	// Alias ranges must respect the engine's mapping granularity, which is the
	// hypervisor's 16 KiB host page there and the 4 KiB guest page elsewhere.
	const size = uint64(0x10000) // >= every engine's granularity
	gran := aliasTestGranularity()
	shared, err := NewSharedBuffer(b, size)
	if err != nil {
		t.Fatal(err)
	}
	pageA := uint64(0x30000000)
	pageB := uint64(0x40000000)
	if pageA%gran != 0 || pageB%gran != 0 || size%gran != 0 {
		t.Fatalf("bad test addresses for granularity 0x%x", gran)
	}
	if err := alias.MemMapAlias(pageA, shared, 0, size, ProtRead|ProtWrite); err != nil {
		t.Fatal(err)
	}
	if err := alias.MemMapAlias(pageB, shared, 0, size, ProtRead|ProtWrite); err != nil {
		t.Fatal(err)
	}
	marker := []byte("SURVIVING-SHARED-PAGE")
	if err := shared.Write(0, marker); err != nil {
		t.Fatal(err)
	}

	// Drop one of the two mappings; the buffer must stay alive.
	if err := b.MemUnmap(pageA, size); err != nil {
		t.Fatalf("unmap A: %v", err)
	}

	// Churn the allocator so a prematurely freed page would be handed out and
	// overwritten by the next writer.
	for i := 0; i < 64; i++ {
		va := 0x70000000 + uint64(i)*0x10000
		if i%2 == 0 {
			buf, err := NewSharedBuffer(b, gran)
			if err != nil {
				t.Fatalf("churn %d: %v", i, err)
			}
			_ = buf.Write(0, []byte("CLOBBER-CLOBBER-CLOBBER!"))
			continue
		}
		if err := b.MemMap(va, gran, ProtRead|ProtWrite); err != nil {
			t.Fatalf("churn %d map: %v", i, err)
		}
		if err := b.MemWrite(va, []byte("CLOBBER-CLOBBER-CLOBBER!")); err != nil {
			t.Fatalf("churn %d write: %v", i, err)
		}
	}

	got, err := b.MemRead(pageB, uint64(len(marker)))
	if err != nil {
		t.Fatalf("read B: %v", err)
	}
	if string(got) != string(marker) {
		t.Fatalf("surviving mapping reads %q, want %q: shared page was freed while still mapped", got, marker)
	}
	viaBuf := make([]byte, len(marker))
	if err := shared.Read(0, viaBuf); err != nil {
		t.Fatalf("buffer read: %v", err)
	}
	if string(viaBuf) != string(marker) {
		t.Fatalf("host buffer reads %q, want %q: shared buffer was freed early", viaBuf, marker)
	}
}
