//go:build hypervisor && darwin && arm64

package emu

import "testing"

func TestHvMapUnmapRejectInvalidRanges(t *testing.T) {
	b := &hypervisorBackend{pages: newHvPageMap()}
	b.pages.add(0x10000, 4096, 3)
	for _, a := range [][2]uint64{{0x10001, 4096}, {0x10000, 1}, {0xfffffffffffff000, 8192}} {
		if err := b.MemMap(a[0], a[1], 3); err == nil {
			t.Fatalf("map accepted %x", a)
		}
		if err := b.MemUnmap(a[0], a[1]); err == nil {
			t.Fatalf("unmap accepted %x", a)
		}
		if len(b.pages.sub) != 1 || b.pages.sub[0x10000] != 3 || len(b.pages.host) != 1 {
			t.Fatal("invalid request mutated ledger")
		}
	}
	if err := b.MemMap(0x20000, 4096, 8); err == nil {
		t.Fatal("invalid prot accepted")
	}
	if len(b.pages.sub) != 1 {
		t.Fatal("invalid prot mutated ledger")
	}
}

func TestHvPageMapHighestAddress(t *testing.T) {
	m := newHvPageMap()
	high := ^uint64(hvSubPageSize - 1)
	m.sub[high] = 1
	if !m.mapped(high, 1) || !m.mapped(high, hvSubPageSize-1) {
		t.Fatal("highest mapped page rejected")
	}
	if m.mapped(high, hvSubPageSize) {
		t.Fatal("wrapped end accepted")
	}
	if !m.mapped(^uint64(0), 0) {
		t.Fatal("empty range rejected")
	}
	if m.mapped(high-hvSubPageSize, hvSubPageSize+1) {
		t.Fatal("missing preceding page accepted")
	}
}

func TestHvMemProtectRejectsInvalidRanges(t *testing.T) {
	b := &hypervisorBackend{pages: newHvPageMap()}
	b.pages.add(0x10000, 4096, 3)
	for _, a := range [][3]uint64{{0x10000, 8192, 1}, {0x10001, 4096, 1}, {0x10000, 1, 1}, {0x10000, 4096, 8}, {0xfffffffffffff000, 8192, 1}} {
		if err := b.MemProtect(a[0], a[1], int(a[2])); err == nil {
			t.Fatalf("accepted %x", a)
		}
		if b.pages.sub[0x10000] != 3 {
			t.Fatal("invalid request changed ledger")
		}
	}
	if b.pages.mapped(^uint64(0)-1, 4) {
		t.Fatal("wrapped range considered mapped")
	}
	b.pages.protectIfMapped(0x10000, 4096, 1)
	if b.pages.sub[0x10000] != 1 {
		t.Fatal("valid ledger update not recorded")
	}
}

func TestHvPageMapRemoveMultipleSubpages(t *testing.T) {
	m := newHvPageMap()
	m.add(0x10000, hvPageSize, 3)
	unmapped, changed := m.remove(0x10000, hvPageSize)
	if len(unmapped) != 1 || unmapped[0] != 0x10000 || len(changed) != 0 || len(m.host) != 0 || len(m.sub) != 0 {
		t.Fatalf("unmap=%x changed=%v host=%v sub=%v", unmapped, changed, m.host, m.sub)
	}
	mapped, _ := m.add(0x10000, hvSubPageSize, 1)
	if mapped[0x10000] != 1 {
		t.Fatal("remap did not request host allocation")
	}
}

func TestHvPageMapRemoveRecomputesFinalPermissions(t *testing.T) {
	m := newHvPageMap()
	m.add(0x10000, 3*hvSubPageSize, 3)
	m.add(0x13000, hvSubPageSize, 1)
	unmapped, changed := m.remove(0x10000, 3*hvSubPageSize)
	if len(unmapped) != 0 || changed[0x10000] != 1 || m.host[0x10000] != 1 || len(m.sub) != 1 {
		t.Fatalf("unmap=%x changed=%v host=%v sub=%v", unmapped, changed, m.host, m.sub)
	}
}
