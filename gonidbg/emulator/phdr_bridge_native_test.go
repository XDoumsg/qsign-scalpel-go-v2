//go:build unicorn && dynarmic

package emulator

import (
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/loader"
	"testing"
)

func TestPHDRBridgeNativeCallbacks(t *testing.T) {
	testPHDRBridgeCallbacks(t, []string{"unicorn", "dynarmic"})
}

func testPHDRBridgeCallbacks(t *testing.T, engines []string) {
	for _, engine := range engines {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			e.modules = nil // Isolate enumeration from boot libraries.
			for i := 0; i < 2; i++ {
				base := uint64(0x71000000 + i*0x10000)
				name := []string{"a.so", "b.so"}[i]
				if err := e.be.MemMap(base, 4096, ProtRead|ProtWrite); err != nil {
					t.Fatal(err)
				}
				if err := e.mem.Map(base, 4096, ProtRead|ProtWrite, name); err != nil {
					t.Fatal(err)
				}
				e.modules = append(e.modules, &Module{Name: name, Base: base, Img: &loader.Image{PHOffset: 64, PHEntrySize: 56, ProgramHeaders: make([]elf.ProgHeader, 1), Segments: []loader.Segment{{FileSz: 4096, MemSz: 4096}}}})
			}
			// ldr x3,[x2]; add x3,x3,#1; str x3,[x2]; mov w0,#0; ret
			callback := e.Alloc(4096, ProtAll)
			code := []uint32{0xf9400043, 0x91000463, 0xf9000043, 0x52800000, 0xd65f03c0}
			bytes := make([]byte, len(code)*4)
			for i, v := range code {
				binary.LittleEndian.PutUint32(bytes[i*4:], v)
			}
			if err := e.be.MemWrite(callback, bytes); err != nil {
				t.Fatal(err)
			}
			data := e.Malloc(8)
			bridge := e.makePHDRBridge()
			result, err := e.CallFunc(bridge, callback, data)
			if err != nil || result != 0 {
				t.Fatalf("result=%d err=%v", result, err)
			}
			assertReleased := func() {
				t.Helper()
				for _, r := range e.mem.Regions() {
					if r.Desc == "phdr-snapshot" {
						t.Fatalf("snapshot leaked: %+v", r)
					}
				}
			}
			assertReleased()
			got, err := e.be.MemRead(data, 8)
			if err != nil || binary.LittleEndian.Uint64(got) != 2 {
				t.Fatalf("callbacks=%x err=%v", got, err)
			}
			// Separate code address avoids instruction-cache invalidation dependence.
			early := e.Alloc(4096, ProtAll)
			binary.LittleEndian.PutUint32(bytes[12:], 0x528000e0) // mov w0,#7
			if err := e.be.MemWrite(early, bytes); err != nil {
				t.Fatal(err)
			}
			if err := e.be.MemWrite(data, make([]byte, 8)); err != nil {
				t.Fatal(err)
			}
			result, err = e.CallFunc(bridge, early, data)
			if err != nil || result != 7 {
				t.Fatalf("early result=%d err=%v", result, err)
			}
			assertReleased()
			got, err = e.be.MemRead(data, 8)
			if err != nil || binary.LittleEndian.Uint64(got) != 1 {
				t.Fatalf("early callbacks=%x err=%v", got, err)
			}
			// Outer callback saves info across an inner iteration, then reads
			// its module base: this detects premature outer snapshot release.
			nestedCode, _ := hex.DecodeString("fd7bbea9f35301a9f30300aaf40302aa830e40f963040091830e00f9830240f9800640f9810a40f960003fd6640240f9851240f9a500048b851200f900008052f35341a9fd7bc2a8c0035fd6")
			nested := e.Alloc(4096, ProtAll)
			if err := e.be.MemWrite(nested, nestedCode); err != nil {
				t.Fatal(err)
			}
			innerCount := e.WriteScratch(make([]byte, 8))
			args := make([]byte, 40)
			for i, v := range []uint64{bridge, callback, innerCount} {
				binary.LittleEndian.PutUint64(args[i*8:], v)
			}
			nestedData := e.WriteScratch(args)
			saved := map[emu.Reg]uint64{}
			for _, r := range []emu.Reg{emu.RegX23} {
				v := uint64(r) + 0x123400
				if err := e.be.RegWrite(r, v); err != nil {
					t.Fatal(err)
				}
				saved[r] = v
			}
			saved[emu.RegSP], err = e.be.RegRead(emu.RegSP)
			if err != nil {
				t.Fatal(err)
			}
			result, err = e.CallFunc(bridge, nested, nestedData)
			if err != nil || result != 0 {
				t.Fatalf("nested result=%d err=%v", result, err)
			}
			assertReleased()
			for r, want := range saved {
				v, err := e.be.RegRead(r)
				if err != nil || v != want {
					t.Fatalf("register %v got=%x want=%x err=%v", r, v, want, err)
				}
			}
			got, err = e.be.MemRead(innerCount, 8)
			if err != nil || binary.LittleEndian.Uint64(got) != 4 {
				t.Fatalf("inner count=%x err=%v", got, err)
			}
			got, err = e.be.MemRead(nestedData+24, 16)
			if err != nil || binary.LittleEndian.Uint64(got) != 2 || binary.LittleEndian.Uint64(got[8:]) != 0xe2010000 {
				t.Fatalf("outer count/base sum=%x err=%v", got, err)
			}
			// A callback fetch fault bypasses the bridge's normal release SVC.
			badCallback := e.Alloc(4096, ProtRead|ProtWrite)
			faulted := e.newFiber(bridge, badCallback)
			if err := e.runFiberSlice(faulted); err != nil || faulted.state != fsDone {
				t.Fatalf("fiber fault not reported: %v state=%v", err, faulted.state)
			}
			assertReleased()
			exitCallback := e.Alloc(4096, ProtAll)
			exitCode := make([]byte, 8)
			binary.LittleEndian.PutUint32(exitCode, 0xd2800ba8)     // mov x8,93
			binary.LittleEndian.PutUint32(exitCode[4:], 0xd4000001) // svc
			if err := e.be.MemWrite(exitCallback, exitCode); err != nil {
				t.Fatal(err)
			}
			exited := e.newFiber(bridge, exitCallback)
			if err := e.runFiberSlice(exited); err != nil || exited.state != fsDone {
				t.Fatalf("fiber exit: %v state=%v", err, exited.state)
			}
			assertReleased()
			if _, err := e.CallFunc(bridge, badCallback, data); err == nil {
				t.Fatal("non-executable callback did not fail")
			}
			assertReleased()
		})
	}
}
