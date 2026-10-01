package emulator

import (
	"debug/elf"
	"path"

	"github.com/sisi0318/gonidbg/internal/loader"
	"github.com/sisi0318/gonidbg/internal/memory"
)

// moduleGuestName is shared by maps, dladdr and dl_iterate_phdr. Without an
// explicit guest path only publish the basename, never a host directory.
func moduleGuestName(m *Module) string {
	if m.GuestPath != "" {
		return m.GuestPath
	}
	return path.Base(m.Name)
}

func moduleSegmentRange(base uint64, s loader.Segment) (uint64, uint64, bool) {
	const max = ^uint64(0)
	if s.MemSz == 0 || s.Vaddr > max-s.MemSz {
		return 0, 0, false
	}
	end := s.Vaddr + s.MemSz
	if end > max-(memory.PageSize-1) {
		return 0, 0, false
	}
	lo, hi := pageDown(s.Vaddr), pageUp(end)
	if base > max-hi {
		return 0, 0, false
	}
	return base + lo, base + hi, true
}

// moduleSymbolAt uses ELF sizes; zero-size symbols only match their entry.
// For overlapping definitions choose the highest start, then lexical name.
func moduleSymbolAt(m *Module, addr uint64) (string, uint64) {
	if m == nil || m.Img == nil || addr < m.Base {
		return "", 0
	}
	offset := addr - m.Base
	name := ""
	var start uint64
	for _, s := range m.Img.Syms {
		if s.Undef || s.Name == "" || (s.Bind != elf.STB_GLOBAL && s.Bind != elf.STB_WEAK) || s.Type == elf.STT_TLS {
			continue
		}
		// Reserved section indexes are not ordinary load-bias-relative storage.
		if s.Section >= elf.SHN_LORESERVE || (s.Visibility != elf.STV_DEFAULT && s.Visibility != elf.STV_PROTECTED) {
			continue
		}
		if offset < s.Value || (offset != s.Value && (s.Size == 0 || offset-s.Value >= s.Size)) {
			continue
		}
		if name == "" || s.Value > start || (s.Value == start && s.Name < name) {
			name, start = s.Name, s.Value
		}
	}
	// Synthetic images may provide only Exports. Preserve exact-entry behavior.
	if len(m.Img.Syms) == 0 {
		for n, v := range m.Img.Exports {
			if v == offset && (name == "" || n < name) {
				name, start = n, v
			}
		}
	}
	if name == "" {
		return "", 0
	}
	return name, m.Base + start
}

// ModuleForAddress resolves an address using live mapped segments, not the
// module's overall LoadSpan (which can include holes). Removed mappings do not
// retain module ownership. Anonymous replacements with a different description
// are not attributed to the old ELF image.
func (e *Emulator) ModuleForAddress(addr uint64) *Module {
	if e == nil || e.mem == nil {
		return nil
	}
	r, ok := e.mem.Find(addr)
	if !ok {
		return nil
	}
	for _, m := range e.modules {
		if m == nil || m.Img == nil || r.Desc != m.Name {
			continue
		}
		for _, s := range m.Img.Segments {
			lo, hi, valid := moduleSegmentRange(m.Base, s)
			if valid && addr >= lo && addr < hi {
				return m
			}
		}
	}
	return nil
}
