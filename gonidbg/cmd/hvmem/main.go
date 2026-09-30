//go:build hypervisor || dynarmic || unicorn || kvm

// hvmem: differential memory-path test. The sign path drives MemWrite in small
// pieces (sysRead writes file chunks; readCStr walks one byte at a time), so
// this hammers that pattern and reports any byte that does not round-trip.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/sisi0318/gonidbg/internal/emu"
)

const (
	base = 0x40000000
	size = 0x40000 // 256 KiB, spans many 16 KiB host pages
	prot = 3
)

func main() {
	engine := flag.String("engine", "", "CPU engine: unicorn | dynarmic | hypervisor | kvm (Linux ARM64; default: auto / $GONIDBG_ENGINE)")
	flag.Parse()
	fmt.Printf("engines: %s\n", strings.Join(emu.Available(), ", "))
	be, err := emu.NewNamed(*engine)
	if err != nil {
		fmt.Println("FAIL new:", err)
		os.Exit(1)
	}
	defer be.Close()
	if e, x := emu.Resolve(*engine); x == nil {
		fmt.Println("engine:", e)
	}

	if err := be.MemMap(base, size, prot); err != nil {
		fmt.Println("FAIL map:", err)
		os.Exit(1)
	}

	fails := 0

	// 1. Cross-16KiB-boundary write, as sysRead does for a file chunk.
	for _, off := range []uint64{0x3ff0, 0x7ff0, 0xbff0, 0xfff0, 0x13ff0} {
		want := make([]byte, 0x40)
		for i := range want {
			want[i] = byte(off + uint64(i)*7)
		}
		if err := be.MemWrite(base+off, want); err != nil {
			fmt.Printf("FAIL write @0x%x: %v\n", off, err)
			fails++
			continue
		}
		got, err := be.MemRead(base+off, uint64(len(want)))
		if err != nil {
			fmt.Printf("FAIL read @0x%x: %v\n", off, err)
			fails++
			continue
		}
		if !bytes.Equal(got, want) {
			fmt.Printf("MISMATCH @0x%x\n  want=%x\n  got =%x\n", off, want, got)
			fails++
		}
	}

	// 2. Byte-at-a-time writes then a bulk read (readCStr in reverse).
	pat := []byte("hello\x00world\x00")
	for i, b := range pat {
		if err := be.MemWrite(base+0x1000+uint64(i), []byte{b}); err != nil {
			fmt.Printf("FAIL byte write %d: %v\n", i, err)
			fails++
			break
		}
	}
	got, err := be.MemRead(base+0x1000, uint64(len(pat)))
	if err != nil {
		fmt.Println("FAIL bulk read:", err)
		fails++
	} else if !bytes.Equal(got, pat) {
		fmt.Printf("MISMATCH bytewise: want=%x got=%x\n", pat, got)
		fails++
	}

	// 3. Large write spanning many host pages, read back in one call.
	big := make([]byte, 0x30000)
	for i := range big {
		big[i] = byte(i * 31)
	}
	if err := be.MemWrite(base+0x4000, big); err != nil {
		fmt.Println("FAIL big write:", err)
		fails++
	} else if got, err := be.MemRead(base+0x4000, uint64(len(big))); err != nil {
		fmt.Println("FAIL big read:", err)
		fails++
	} else if !bytes.Equal(got, big) {
		bad := -1
		for i := range got {
			if got[i] != big[i] {
				bad = i
				break
			}
		}
		fmt.Printf("MISMATCH big at +0x%x: want=%02x got=%02x\n", bad, big[bad], got[bad])
		fails++
	}

	// 4. Reads of an unmapped page zero-fill rather than failing. This is the
	// dynarmic contract (dyn_shim.cpp read(): `else std::memset(d + i, 0,
	// chunk)`), and the emulator's Go layers rely on it: the strlen/memcmp
	// Replace() hooks walk pointers that may legitimately be null, and
	// strlen(NULL) must return 0 rather than fault.
	if b, err := be.MemRead(0x70000000, 16); err != nil {
		fmt.Printf("FAIL unmapped read errored (want zero-fill): %v\n", err)
		fails++
	} else if !allZero(b) {
		fmt.Printf("FAIL unmapped read returned %x (want all zero)\n", b)
		fails++
	}

	// 5. Sub-page unmap: unmapping one 4 KiB page of a still-shared 16 KiB host
	// page must make that page read as zero, not as stale pre-unmap bytes. The
	// host page has to stay mapped for its three neighbours, so only the
	// sub-page map can express this.
	if err := be.MemUnmap(base+0x8000, 0x1000); err != nil {
		fmt.Println("FAIL unmap sub-page:", err)
		fails++
	} else if b, err := be.MemRead(base+0x8000, 4); err != nil {
		fmt.Printf("FAIL unmapped sub-page read errored (want zero-fill): %v\n", err)
		fails++
	} else if !allZero(b) {
		fmt.Printf("FAIL unmapped sub-page returned stale bytes: %x\n", b)
		fails++
	}

	if fails == 0 {
		fmt.Println("MEM OK — all round-trips exact")
		return
	}
	fmt.Printf("MEM FAILED (%d)\n", fails)
	os.Exit(1)
}

// allZero reports whether every byte of b is zero, for the zero-fill assertions.
func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
