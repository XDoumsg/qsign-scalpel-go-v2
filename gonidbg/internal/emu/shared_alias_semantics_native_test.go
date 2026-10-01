//go:build (unicorn || dynarmic || hypervisor) && cgo

package emu

import (
	"testing"
)

// Real MAP_SHARED semantics: two guest virtual ranges backed by one host buffer
// must observe each other's stores. A copy taken at map time would pass a naive
// "same initial bytes" check but fail this one, which is exactly why the test
// writes through one mapping and reads through the other.
func TestSharedAliasVisibilityNative(t *testing.T) {
	b, alias, err := newAliasTestBackend(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })

	const (
		pageA = uint64(0x30000000)
		pageB = uint64(0x40000000)
	)
	gran := aliasTestGranularity()
	size := gran
	shared, err := NewSharedBuffer(b, size)
	if err != nil {
		t.Fatal(err)
	}
	if err := alias.MemMapAlias(pageA, shared, 0, size, ProtRead|ProtWrite); err != nil {
		t.Fatalf("map A: %v", err)
	}
	if err := alias.MemMapAlias(pageB, shared, 0, size, ProtRead|ProtWrite); err != nil {
		t.Fatalf("map B: %v", err)
	}

	// Write through A.
	payload := []byte("SHARED-VIA-ALIAS")
	if err := b.MemWrite(pageA, payload); err != nil {
		t.Fatalf("write A: %v", err)
	}
	// Read back through B: only true sharing makes this succeed.
	got, err := b.MemRead(pageB, uint64(len(payload)))
	if err != nil {
		t.Fatalf("read B: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("B observed %q, want %q (mappings are not shared)", got, payload)
	}

	// And through the buffer the kernel owns.
	viaBuf := make([]byte, len(payload))
	if err := shared.Read(0, viaBuf); err != nil {
		t.Fatalf("buffer read: %v", err)
	}
	if string(viaBuf) != string(payload) {
		t.Fatalf("host buffer observed %q, want %q", viaBuf, payload)
	}

	// A store into the buffer must be visible through both guest mappings.
	if err := shared.Write(0, []byte("FROM-HOST")); err != nil {
		t.Fatalf("buffer write: %v", err)
	}
	for name, va := range map[string]uint64{"A": pageA, "B": pageB} {
		got, err := b.MemRead(va, 9)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if string(got) != "FROM-HOST" {
			t.Fatalf("%s observed %q, want %q", name, got, "FROM-HOST")
		}
	}

	// Unmapping one range must leave the other mapped and still shared: this is
	// where an ownership bug (freeing the buffer on first unmap) shows up.
	if err := b.MemUnmap(pageA, size); err != nil {
		t.Fatalf("unmap A: %v", err)
	}
	got, err = b.MemRead(pageB, 9)
	if err != nil {
		t.Fatalf("read B after unmap A: %v", err)
	}
	if string(got) != "FROM-HOST" {
		t.Fatalf("B after unmap A observed %q, want %q", got, "FROM-HOST")
	}
	// The surviving mapping stays writable and visible in the buffer.
	if err := b.MemWrite(pageB, []byte("SURVIVOR")); err != nil {
		t.Fatalf("write B after unmap A: %v", err)
	}
	viaBuf = make([]byte, 8)
	if err := shared.Read(0, viaBuf); err != nil {
		t.Fatalf("buffer read after unmap A: %v", err)
	}
	if string(viaBuf) != "SURVIVOR" {
		t.Fatalf("buffer after unmap A = %q, want %q", viaBuf, "SURVIVOR")
	}
}

// Distinct buffers must stay independent: aliasing must not accidentally make
// every mapping share one global buffer.
func TestSharedAliasIsolationNative(t *testing.T) {
	b, alias, err := newAliasTestBackend(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })

	size := aliasTestGranularity()
	first, err := NewSharedBuffer(b, size)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewSharedBuffer(b, size)
	if err != nil {
		t.Fatal(err)
	}
	pageA, pageC := uint64(0x30000000), uint64(0x50000000)
	if err := alias.MemMapAlias(pageA, first, 0, size, ProtRead|ProtWrite); err != nil {
		t.Fatal(err)
	}
	if err := alias.MemMapAlias(pageC, second, 0, size, ProtRead|ProtWrite); err != nil {
		t.Fatal(err)
	}
	if err := b.MemWrite(pageA, []byte("ONLY-A")); err != nil {
		t.Fatal(err)
	}
	got, err := b.MemRead(pageC, 6)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) == "ONLY-A" {
		t.Fatal("distinct shared buffers are cross-visible; aliasing is not scoped per buffer")
	}
}

// A buffer offset must map the requested window, not always the start.
func TestSharedAliasOffsetNative(t *testing.T) {
	b, alias, err := newAliasTestBackend(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })

	size := 2 * aliasTestGranularity() // two pages: use the second
	shared, err := NewSharedBuffer(b, size)
	if err != nil {
		t.Fatal(err)
	}
	half := size / 2
	if err := shared.Write(half, []byte("SECOND-PAGE")); err != nil {
		t.Fatal(err)
	}
	const page = uint64(0x60000000)
	if err := alias.MemMapAlias(page, shared, half, half, ProtRead|ProtWrite); err != nil {
		t.Fatal(err)
	}
	got, err := b.MemRead(page, 11)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "SECOND-PAGE" {
		t.Fatalf("offset mapping observed %q, want %q", got, "SECOND-PAGE")
	}
	// Writing the mapping must land at the offset, not at buffer start.
	if err := b.MemWrite(page, []byte("OVERWRITE!!")); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 11)
	if err := shared.Read(0, head); err != nil {
		t.Fatal(err)
	}
	if string(head) == "OVERWRITE!!" {
		t.Fatal("offset mapping wrote to buffer start instead of the requested offset")
	}
	tail := make([]byte, 11)
	if err := shared.Read(half, tail); err != nil {
		t.Fatal(err)
	}
	if string(tail) != "OVERWRITE!!" {
		t.Fatalf("offset mapping wrote %q, want %q", tail, "OVERWRITE!!")
	}
}
