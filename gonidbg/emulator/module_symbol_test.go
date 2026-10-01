package emulator

import (
	"debug/elf"
	"github.com/sisi0318/gonidbg/internal/loader"
	"testing"
)

func TestModuleSymbolRanges(t *testing.T) {
	m := &Module{Base: 0x10000, Img: &loader.Image{Syms: []loader.Sym{
		{Name: "fun", Value: 0x100, Size: 0x20, Bind: elf.STB_GLOBAL},
		{Name: "zero", Value: 0x200, Bind: elf.STB_WEAK},
		{Name: "import", Value: 0x300, Size: 32, Bind: elf.STB_GLOBAL, Undef: true},
		{Name: "local", Value: 0x400, Size: 32, Bind: elf.STB_LOCAL},
		{Name: "hidden", Value: 0x600, Size: 32, Bind: elf.STB_GLOBAL, Visibility: elf.STV_HIDDEN},
		{Name: "internal", Value: 0x700, Size: 32, Bind: elf.STB_GLOBAL, Visibility: elf.STV_INTERNAL},
		{Name: "protected", Value: 0x800, Size: 32, Bind: elf.STB_GLOBAL, Visibility: elf.STV_PROTECTED},
		{Name: "absolute", Value: 0x900, Size: 32, Bind: elf.STB_GLOBAL, Section: elf.SHN_ABS},
		{Name: "tls", Value: 0x500, Size: 32, Bind: elf.STB_GLOBAL, Type: elf.STT_TLS},
	}}}
	for _, tc := range []struct {
		addr  uint64
		name  string
		start uint64
	}{
		{0x10600, "", 0}, {0x10700, "", 0}, {0x10804, "protected", 0x10800}, {0x10900, "", 0},
		{0x10100, "fun", 0x10100}, {0x1011f, "fun", 0x10100}, {0x10120, "", 0},
		{0x10200, "zero", 0x10200}, {0x10201, "", 0}, {0x10300, "", 0}, {0x10400, "", 0}, {0x10500, "", 0},
	} {
		n, a := moduleSymbolAt(m, tc.addr)
		if n != tc.name || a != tc.start {
			t.Fatalf("%x => %s %x", tc.addr, n, a)
		}
	}
}
