//go:build hypervisor && darwin && arm64

package emu

import "sync"

// The hypervisor maps guest memory in whole host pages, which on Apple Silicon
// are 16 KiB, but the rest of this emulator — the loader, the syscall layer and
// the page allocator — works in 4 KiB units, like the unicorn and dynarmic
// backends and like the Android guests being emulated. Changing the guest's
// page size would move guest-visible addresses and break that compatibility, so
// the difference is absorbed here instead.
//
// hvPageMap keeps one protection value per 4 KiB guest page. A 16 KiB hypervisor
// page is mapped when the first of its four sub-pages is requested and released
// only when the last one goes away. The merged host permissions are bookkeeping;
// the shim's stage-1 tables enforce the individual 4KiB sub-page permissions.
const (
	// hvPageShift matches HV_PAGE_BITS in hv_shim.c.
	hvPageShift = 14
	hvPageSize  = 1 << hvPageShift

	hvSubPageShift = 12
	hvSubPageSize  = 1 << hvSubPageShift
	hvSubPerHost   = 1 << (hvPageShift - hvSubPageShift) // 4 sub-pages per host page
)

type hvPageMap struct {
	mu sync.Mutex
	// host holds the merged protection of each mapped 16 KiB page, keyed by
	// host page base. sub holds the requested protection of each 4 KiB page
	// that is currently mapped, keyed by sub-page base.
	host map[uint64]int
	sub  map[uint64]int
}

func newHvPageMap() *hvPageMap {
	return &hvPageMap{host: map[uint64]int{}, sub: map[uint64]int{}}
}

func hvHostBase(addr uint64) uint64 { return addr &^ (hvPageSize - 1) }
func hvSubBase(addr uint64) uint64  { return addr &^ (hvSubPageSize - 1) }

// mergeProt combines two protection bit sets.
func mergeProt(a, b int) int { return a | b }

// add records a 4 KiB mapping of addr..addr+size. It returns the host pages
// that must be mapped (with their merged protection) and the host pages whose
// protection changed.
func (m *hvPageMap) add(addr, size uint64, prot int) (toMap map[uint64]int, toProtect map[uint64]int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.addLocked(addr, size, prot)
}

func (m *hvPageMap) addLocked(addr, size uint64, prot int) (toMap map[uint64]int, toProtect map[uint64]int) {
	toMap = map[uint64]int{}
	toProtect = map[uint64]int{}
	for a := hvSubBase(addr); a < addr+size; a += hvSubPageSize {
		if old, ok := m.sub[a]; ok {
			if old == prot {
				continue
			}
			m.sub[a] = mergeProt(old, prot)
		} else {
			m.sub[a] = prot
		}
		h := hvHostBase(a)
		want := 0
		for i := uint64(0); i < hvSubPerHost; i++ {
			if p, ok := m.sub[h+i*hvSubPageSize]; ok {
				want = mergeProt(want, p)
			}
		}
		if old, ok := m.host[h]; !ok {
			m.host[h] = want
			toMap[h] = want
		} else if old != want {
			m.host[h] = want
			toProtect[h] = want
		}
	}
	return toMap, toProtect
}

// remove drops a 4 KiB mapping. It returns the host pages that became entirely
// unused and must be unmapped, and those whose protection shrank.
func (m *hvPageMap) remove(addr, size uint64) (toUnmap []uint64, toProtect map[uint64]int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	toProtect = map[uint64]int{}
	seen := map[uint64]bool{}
	for a := hvSubBase(addr); a < addr+size; a += hvSubPageSize {
		delete(m.sub, a)
		h := hvHostBase(a)
		seen[h] = true
	}
	// Recompute after all requested sub-pages are removed, not after the
	// first sub-page encountered in each host page.
	for h := range seen {
		want := 0
		any := false
		for i := uint64(0); i < hvSubPerHost; i++ {
			if p, ok := m.sub[h+i*hvSubPageSize]; ok {
				want = mergeProt(want, p)
				any = true
			}
		}
		if !any {
			delete(m.host, h)
			toUnmap = append(toUnmap, h)
		} else if old := m.host[h]; old != want {
			m.host[h] = want
			toProtect[h] = want
		}
	}
	return toUnmap, toProtect
}

// protect changes the protection of an already mapped 4 KiB range. It returns
// the host pages whose protection changed.
func (m *hvPageMap) protect(addr, size uint64, prot int) map[uint64]int {
	m.mu.Lock()
	defer m.mu.Unlock()
	toProtect := map[uint64]int{}
	for a := hvSubBase(addr); a < addr+size; a += hvSubPageSize {
		m.sub[a] = prot
		h := hvHostBase(a)
		want := 0
		for i := uint64(0); i < hvSubPerHost; i++ {
			if p, ok := m.sub[h+i*hvSubPageSize]; ok {
				want = mergeProt(want, p)
			}
		}
		if old, ok := m.host[h]; ok && old != want {
			m.host[h] = want
			toProtect[h] = want
		}
	}
	return toProtect
}

// protectIfMapped records a protection change for the 4 KiB pages of
// addr..addr+size that are actually mapped, ignoring the rest. Unlike protect
// it does not assume the caller pre-checked the range, and unlike the old
// strict behaviour it never fails: see hypervisorBackend.MemProtect.
func (m *hvPageMap) protectIfMapped(addr, size uint64, prot int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for a := hvSubBase(addr); a < addr+size; a += hvSubPageSize {
		if _, ok := m.sub[a]; !ok {
			continue
		}
		m.sub[a] = prot
	}
}

// unmappedSpans returns the parts of addr..addr+size whose 4 KiB page is not in
// the map, as a mask slice parallel to the range (one bool per 4 KiB page).
//
// The hypervisor's own page table cannot answer this: it works in 16 KiB host
// pages, so unmapping one 4 KiB page of a host page that its three neighbours
// still use leaves the host page mapped. Only this map knows the difference, and
// a read of such a page must yield zeros rather than the stale bytes the host
// page still holds.
func (m *hvPageMap) unmappedSpans(addr, size uint64) []bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := (size + hvSubPageSize - 1) / hvSubPageSize
	missing := make([]bool, 0, n)
	for a := hvSubBase(addr); a < addr+size; a += hvSubPageSize {
		_, ok := m.sub[a]
		missing = append(missing, !ok)
	}
	return missing
}

// mapped reports whether every 4 KiB page of addr..addr+size is mapped.
func (m *hvPageMap) mapped(addr, size uint64) bool {
	if size == 0 {
		return true
	}
	if addr > ^uint64(0)-size {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mappedLocked(addr, size)
}

func (m *hvPageMap) mappedLocked(addr, size uint64) bool {
	if size == 0 {
		return true
	}
	if addr > ^uint64(0)-size {
		return false
	}
	last := hvSubBase(addr + size - 1)
	for a := hvSubBase(addr); ; a += hvSubPageSize {
		if _, ok := m.sub[a]; !ok {
			return false
		}
		if a == last {
			return true
		}
	}
}
