package kernel

import (
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestAddressSpaceLimitReplacementBoundaries(t *testing.T) {
	c := &Context{Mem: memory.NewSpace(), resourceLimits: map[uint32]ResourceLimit{RLimitAS: {Soft: 4096, Hard: 8192}}}
	if err := c.Mem.Map(0x10000, 8192, 0, "existing PROT_NONE"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name            string
		add, addr, size uint64
		want            bool
	}{
		{"growth above lowered limit", 4096, 0, 0, false},
		{"same size replacement allowed", 8192, 0x10000, 8192, true},
		{"shrinking replacement allowed", 4096, 0x10000, 8192, true},
		{"unmapped space earns no credit", 4096, 0x20000, 8192, false},
		{"overlap credits only mapped pages", 8192, 0xf000, 8192, false},
		{"wrapped removal rejected", 0, ^uint64(0) - 4095, 8192, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := c.addressSpaceAllows(tc.add, tc.addr, tc.size); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
	if c.CanAllocateAddressSpace(^uint64(0)) {
		t.Fatal("rounded allocation overflow accepted")
	}
	if len(c.Mem.Regions()) != 1 {
		t.Fatal("checks mutated memory ledger")
	}
}
