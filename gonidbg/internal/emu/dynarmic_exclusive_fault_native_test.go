//go:build dynarmic && cgo

package emu

import "testing"

func TestDynarmicExclusiveFaultClearsReservationNative(t *testing.T) {
	b, err := newDynarmicBackend()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const code, until, addr = uint64(0x10000), uint64(0x20000), uint64(0x100030000)
	must(b.MemMap(code, 0x1000, 7))
	must(b.MemMap(addr, 0x1000, 2))
	// ldxr x1,[x0]; ret; stxr w2,x3,[x0]; ret
	must(b.MemWrite(code, []byte{1, 0x7c, 0x5f, 0xc8, 0xc0, 3, 0x5f, 0xd6, 3, 0x7c, 2, 0xc8, 0xc0, 3, 0x5f, 0xd6}))
	must(b.RegWrite(RegX0, addr))
	must(b.RegWrite(RegX3, 0x22))
	must(b.RegWrite(RegLR, until))
	if err := b.Start(code, until); err == nil {
		t.Fatal("LDXR on write-only page succeeded")
	}
	// No host mutation/restore here: the failed read itself must discard the
	// reservation, otherwise a synthetic zero expected value could store 0x22.
	must(b.Start(code+8, until))
	status, err := b.RegRead(RegX2)
	must(err)
	if status != 1 {
		t.Fatalf("STXR after fault status=%d", status)
	}
	data, err := b.MemRead(addr, 8)
	must(err)
	for _, v := range data {
		if v != 0 {
			t.Fatalf("faulting exclusive sequence wrote %x", data)
		}
	}
}
