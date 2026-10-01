package memory

import "testing"

func TestMmapCheckedSkipsFixedAndRejectsOverflow(t *testing.T) {
	s := NewSpace()
	if err := s.Map(MmapBase+4096, 8192, 1, "fixed"); err != nil {
		t.Fatal(err)
	}
	a, err := s.MmapChecked(8192, 3, "dynamic")
	if err != nil || a != MmapBase+12288 {
		t.Fatalf("%x %v", a, err)
	}
	if len(s.Regions()) != 2 {
		t.Fatal("lost fixed region")
	}
	s.mmapTop = ^uint64(0) - 4095
	count := len(s.Regions())
	cursor := s.mmapTop
	for _, n := range []uint64{0, 4096, ^uint64(0)} {
		if _, err := s.MmapChecked(n, 3, "bad"); err == nil {
			t.Fatalf("accepted %x", n)
		}
		if len(s.Regions()) != count || s.mmapTop != cursor {
			t.Fatal("failed allocation changed state")
		}
	}
}
