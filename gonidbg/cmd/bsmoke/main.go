//go:build unicorn || dynarmic || hypervisor || kvm

// bsmoke: exercises the real emu.Backend end-to-end on whichever engine is
// compiled in (pick with -engine / $GONIDBG_ENGINE).
// Guest program: `svc #0 ; add x0,x0,#1`. The interrupt hook (a Go callback)
// does the thing that crashed naive attempts on Windows: maps a FRESH guest
// region and reads/writes it. If x0==16 and the readback is 0xdeadbeef, guest
// execution works including callback-time allocation.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/sisi0318/gonidbg/internal/emu"
)

func must(err error, what string) {
	if err != nil {
		fmt.Printf("FAIL %s: %v\n", what, err)
		os.Exit(1)
	}
}

func verifyStopResume(be emu.Backend) {
	const base = 0x20000
	must(be.MemMap(base, 0x4000, emu.ProtAll), "map resume test")
	// svc #0; add x0,x0,#1; svc #0. Each callback stops execution.
	must(be.MemWrite(base, []byte{1, 0, 0, 0xd4, 0, 4, 0, 0x91, 1, 0, 0, 0xd4}), "write resume test")
	calls := 0
	_, err := be.HookInterrupt(func(b emu.Backend, _ uint32) {
		calls++
		must(b.Stop(), "callback stop")
	})
	must(err, "hook resume test")
	must(be.RegWrite(emu.RegX0, 41), "set resume x0")
	must(be.Start(base, base+12), "first stop")
	pc, err := be.RegRead(emu.RegPC)
	must(err, "read stopped PC")
	if calls != 1 || pc != base+4 {
		panic(fmt.Sprintf("first stop calls=%d pc=%x", calls, pc))
	}
	must(be.Start(pc, base+16), "resume after stop")
	x0, err := be.RegRead(emu.RegX0)
	must(err, "read resumed x0")
	if calls != 2 || x0 != 42 {
		panic(fmt.Sprintf("resume executed no work: calls=%d x0=%d", calls, x0))
	}
	fmt.Println("STOP/RESUME OK")
	must(be.RegWrite(emu.RegNZCV, 0x600003c0), "set saved flags")
	ctx, err := be.SaveContext()
	must(err, "save stopped context")
	defer ctx.Free()
	must(be.RegWrite(emu.RegX0, 99), "clobber x0")
	must(be.Start(base, base+16), "interleave other context")
	must(be.RestoreContext(ctx), "restore stopped context")
	x0, err = be.RegRead(emu.RegX0)
	must(err, "read restored x0")
	pc, err = be.RegRead(emu.RegPC)
	must(err, "read restored pc")
	if x0 != 42 || pc != base+12 {
		panic(fmt.Sprintf("restore mismatch: pc=%x x0=%d", pc, x0))
	}
	fmt.Println("CONTEXT RESTORE OK")

}

func verifySparseLoad(be emu.Backend) {
	const code = 0x24000
	must(be.MemMap(code, 0x4000, emu.ProtAll), "map sparse test")
	// ldr x9,[x9,x11,lsl #3]; svc #0. The data address is outside
	// the default VM IPA aperture, but absent data reads must zero-fill.
	must(be.MemWrite(code, []byte{0x29, 0x79, 0x6b, 0xf8, 1, 0, 0, 0xd4}), "write sparse test")
	must(be.RegWrite(emu.RegX9, 0x7fc15207d8), "set sparse address")
	must(be.RegWrite(emu.RegX0+11, 0), "set sparse offset")
	must(be.Start(code, code+12), "execute sparse load")
	value, err := be.RegRead(emu.RegX9)
	must(err, "read sparse result")
	if value != 0 {
		panic(fmt.Sprintf("sparse load returned %x", value))
	}
	// An unmapped instruction fetch must still fail, not synthesize code.
	if err := be.Start(0x7fc15207d8, 0); err == nil {
		panic("unmapped code fetch succeeded")
	}
	fmt.Println("SPARSE LOAD / UNMAPPED CODE OK")
}

func main() {
	engine := flag.String("engine", "", "CPU engine: unicorn | dynarmic | hypervisor | kvm (Linux ARM64; default: auto / $GONIDBG_ENGINE)")
	flag.Parse()
	fmt.Printf("engines compiled in: %s\n", strings.Join(emu.Available(), ", "))

	be, err := emu.NewNamed(*engine)
	must(err, "emu.NewNamed")
	defer be.Close()
	if eng, e := emu.Resolve(*engine); e == nil {
		fmt.Printf("engine: %s\n", eng)
	}

	const base = 0x1000
	must(be.MemMap(base, 0x1000, emu.ProtAll), "map code")

	// svc #0 (0xD4000001) ; add x0,x0,#1 (0x91000400)
	code := []byte{0x01, 0x00, 0x00, 0xd4, 0x00, 0x04, 0x00, 0x91}
	must(be.MemWrite(base, code), "write code")
	must(be.RegWrite(emu.RegX0, 10), "set x0")

	hookRan := false
	_, err = be.HookInterrupt(func(b emu.Backend, intno uint32) {
		hookRan = true
		// callback-time fresh mapping — the scenario that faults on an
		// M-attached thread if the design were wrong.
		if e := b.MemMap(0x40000000, 0x1000, emu.ProtAll); e != nil {
			fmt.Println("  hook MemMap err:", e)
			return
		}
		if e := b.MemWrite(0x40000000, []byte{0xde, 0xad, 0xbe, 0xef}); e != nil {
			fmt.Println("  hook MemWrite err:", e)
			return
		}
		x0, _ := b.RegRead(emu.RegX0)
		b.RegWrite(emu.RegX0, x0+5)
	})
	must(err, "hook intr")

	must(be.Start(base, base+8), "emu_start")

	x0, _ := be.RegRead(emu.RegX0)
	back, _ := be.MemRead(0x40000000, 4)
	fmt.Printf("hookRan=%v  x0=%d (expect 16)  mmap_readback=%x (expect deadbeef)\n",
		hookRan, x0, back)
	if x0 == 16 && len(back) == 4 && binary.BigEndian.Uint32(back) == 0xdeadbeef {
		fmt.Println("BACKEND OK — engine runs guest code, SVC callback, and callback-time mmap")
		verifyStopResume(be)
		if selected, _ := emu.Resolve(*engine); selected == "hypervisor" {
			verifySparseLoad(be)
		}
		return
	}
	os.Exit(2)
}
