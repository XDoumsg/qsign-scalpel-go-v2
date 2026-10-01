//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import (
	"encoding/binary"
	"testing"
)

// Explicitly share one 16 KiB host page: a permissive neighbour must never
// grant permission to a denied/unmapped 4 KiB guest page.
func TestNativeHypervisorSubpageIsolation(t *testing.T) {
	e, err := New(Config{Engine: "hypervisor", AssetRoot: "../assets"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	const base = uint64(0x60000000)
	if err := e.be.MemMap(base, 16384, ProtAll); err != nil {
		t.Fatal(err)
	}
	code := e.Alloc(4096, ProtAll)
	// ldr x0,[x0]; ret; str x1,[x0]; ret
	words := []uint32{0xf9400000, 0xd65f03c0, 0xf9000001, 0xd65f03c0}
	data := make([]byte, 16)
	for i, w := range words {
		binary.LittleEndian.PutUint32(data[4*i:], w)
	}
	if err := e.be.MemWrite(code, data); err != nil {
		t.Fatal(err)
	}
	for i := uint64(0); i < 4; i++ {
		if err := e.be.MemWrite(base+i*4096, []byte{42, 0, 0, 0, 0, 0, 0, 0}); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.be.MemProtect(base+4096, 4096, 0); err != nil {
		t.Fatal(err)
	}
	if err := e.be.MemProtect(base+8192, 4096, ProtRead); err != nil {
		t.Fatal(err)
	}
	if err := e.be.MemUnmap(base+12288, 4096); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []uint64{base + 4096, base + 12288} {
		if _, err := e.CallFunc(code, addr); err == nil {
			t.Fatalf("denied load %x", addr)
		}
	}
	for _, addr := range []uint64{base + 4096, base + 8192, base + 12288} {
		if _, err := e.CallFunc(code+8, addr, 99); err == nil {
			t.Fatalf("denied store %x", addr)
		}
	}
	for _, addr := range []uint64{base, base + 8192} {
		got, err := e.CallFunc(code, addr)
		if err != nil || got != 42 {
			t.Fatalf("neighbour %x=%d %v", addr, got, err)
		}
	}
	if err := e.be.MemProtect(base+4096, 4096, ProtRead|ProtWrite); err != nil {
		t.Fatal(err)
	}
	if _, err := e.CallFunc(code+8, base+4096, 77); err != nil {
		t.Fatal(err)
	}
	got, err := e.CallFunc(code, base+4096)
	if err != nil || got != 77 {
		t.Fatalf("regrant=%d %v", got, err)
	}
}
