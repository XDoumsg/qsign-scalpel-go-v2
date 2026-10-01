package emulator

import (
	"encoding/binary"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"github.com/sisi0318/gonidbg/internal/memory"
)

type pthreadAttrBackend struct {
	*byteElementsBackend
	protections []ownedThreadMap
}

func (b *pthreadAttrBackend) MemProtect(p, n uint64, prot int) error {
	b.protections = append(b.protections, ownedThreadMap{p, n})
	return nil
}
func (b *pthreadAttrBackend) Stop() error { return nil }
func pthreadFixture(t *testing.T) (*Emulator, *pthreadAttrBackend, func(string, ...uint64) uint64) {
	t.Helper()
	b := &pthreadAttrBackend{byteElementsBackend: &byteElementsBackend{regs: map[emu.Reg]uint64{}, regions: map[uint64][]byte{}}}
	e := &Emulator{be: b, mem: memory.NewSpace()}
	if err := e.mem.Map(0x1000, 4096, ProtRead|ProtWrite, "attr fixture"); err != nil {
		t.Fatal(err)
	}
	_ = b.MemMap(0x1000, 4096, ProtRead|ProtWrite)
	call := func(op string, args ...uint64) uint64 {
		for i := 0; i < 4; i++ {
			b.regs[emu.Reg(int(emu.RegX0)+i)] = 0
		}
		for i, x := range args {
			b.regs[emu.Reg(int(emu.RegX0)+i)] = x
		}
		if op == "create" {
			hostPthreadCreate(e, b)
		} else {
			pthreadAttrHook(op)(e, b)
		}
		return b.regs[emu.RegX0]
	}
	return e, b, call
}
func TestPthreadAttrBionicRoundtrip(t *testing.T) {
	e, b, call := pthreadFixture(t)
	if code := call("init", 0x1000); code != 0 {
		t.Fatal(code)
	}
	raw, _ := b.MemRead(0x1000, 56)
	if binary.LittleEndian.Uint64(raw[16:]) != pthreadStackDefault || binary.LittleEndian.Uint64(raw[24:]) != 4096 {
		t.Fatal("guest ABI defaults")
	}
	for _, tc := range []struct {
		set, get string
		value    uint64
		width    uint64
	}{{"setdetachstate", "getdetachstate", 1, 4}, {"setstacksize", "getstacksize", 65537, 8}, {"setguardsize", "getguardsize", 8193, 8}} {
		if call(tc.set, 0x1000, tc.value) != 0 || call(tc.get, 0x1000, 0x1100) != 0 {
			t.Fatal(tc.set)
		}
		got, _ := b.MemRead(0x1100, 8)
		if tc.width == 4 {
			got = append(got[:4], 0, 0, 0, 0)
		}
		if binary.LittleEndian.Uint64(got) != tc.value {
			t.Fatal(tc.get)
		}
	}
	if call("setstack", 0x1000, 0x20000, 32768) != 0 || call("getstack", 0x1000, 0x1100, 0x1108) != 0 {
		t.Fatal("stack roundtrip")
	}
	raw, _ = b.MemRead(0x1100, 16)
	if binary.LittleEndian.Uint64(raw) != 0x20000 || binary.LittleEndian.Uint64(raw[8:]) != 32768 {
		t.Fatal("stack outputs")
	}
	// Ordinary byte copies keep the explicit bionic ABI usable.
	raw, _ = b.MemRead(0x1000, 56)
	_ = b.MemWrite(0x1200, raw)
	if _, code := e.readPthreadAttr(0x1200); code != 0 {
		t.Fatal("copied attrs")
	}
	if call("destroy", 0x1000) != 0 || call("getstacksize", 0x1000, 0x1100) != 22 {
		t.Fatal("destroy poison")
	}
}
func TestPthreadAttrInvalidArguments(t *testing.T) {
	e, b, call := pthreadFixture(t)
	call("init", 0x1000)
	before, _ := b.MemRead(0x1000, 56)
	for _, tc := range []struct {
		op   string
		x, y uint64
	}{{"setdetachstate", 2, 0}, {"setstacksize", 16383, 0}, {"setstack", 0x20001, 32768}, {"setstack", 0x20000, 32769}, {"setstack", ^uint64(4095), 16384}} {
		if got := call(tc.op, 0x1000, tc.x, tc.y); got != 22 {
			t.Fatalf("%s=%d", tc.op, got)
		}
	}
	after, _ := b.MemRead(0x1000, 56)
	if string(before) != string(after) {
		t.Fatal("invalid setter mutated attr")
	}
	if call("getstack", 0x1000, 0x1100, 0) != 14 {
		t.Fatal("bad output")
	}
	_ = e.mem.Protect(0x1000, 4096, ProtRead)
	if call("setguardsize", 0x1000, 0) != 14 || call("init", 0x1000) != 14 {
		t.Fatal("read-only attr write")
	}
	if call("getstacksize", 0, 0x1100) != 14 {
		t.Fatal("null attr")
	}
}
func TestPthreadAttrCreateOwnedAndCallerStacks(t *testing.T) {
	for _, caller := range []bool{false, true} {
		t.Run(map[bool]string{false: "owned", true: "caller"}[caller], func(t *testing.T) {
			e, b, call := pthreadFixture(t)
			call("init", 0x1000)
			call("setdetachstate", 0x1000, 1)
			call("setstacksize", 0x1000, 32768)
			call("setguardsize", 0x1000, 4097)
			if caller {
				_ = e.mem.Map(0x20000, 32768, ProtRead|ProtWrite, "caller stack")
				_ = b.MemMap(0x20000, 32768, ProtRead|ProtWrite)
				call("setstack", 0x1000, 0x20000, 32768)
			}
			if got := call("create", 0x1100, 0x1000, 0x9999, 123); got != 0 {
				t.Fatalf("create=%d", got)
			}
			f := e.fibers[0]
			if !f.detached || f.sp%16 != 0 {
				t.Fatal("detach or alignment")
			}
			if caller {
				if f.sp != 0x28000 || len(b.protections) != 0 {
					t.Fatal("caller stack bounds/guard")
				}
			} else {
				if len(b.protections) != 1 || b.protections[0].size != 8192 {
					t.Fatal("rounded guard")
				}
				r, _ := e.mem.Find(b.protections[0].addr)
				if r.Prot != ProtNone {
					t.Fatal("guard permissions")
				}
			}
			call("destroy", 0x1000) // independent lifetime of attribute and live thread
			e.finishFiber(f)
			if !f.reaped || len(f.ownedMaps) != 0 {
				t.Fatal("owned resources not released")
			}
			if caller {
				if _, ok := e.mem.Find(0x20000); !ok || b.regions[0x20000] == nil {
					t.Fatal("unmapped caller stack")
				}
			}
		})
	}
}
func TestPthreadAttrCreateStackLimit(t *testing.T) {
	e, b, call := pthreadFixture(t)
	e.kctx = &kernel.Context{B: b, Mem: e.mem}
	call("init", 0x1000)
	call("setstacksize", 0x1000, (8<<20)+4096)
	if call("create", 0x1100, 0x1000, 0x9999, 0) != 11 || len(e.fibers) != 0 || len(e.mem.Regions()) != 1 {
		t.Fatal("stack limit not applied before allocation")
	}
}

func TestPthreadAttrCreateFailureAndBounds(t *testing.T) {
	e, b, call := pthreadFixture(t)
	call("init", 0x1000)
	call("setstack", 0x1000, 0x20000, 32768)
	if call("create", 0x1100, 0x1000, 0x9999, 0) != 22 || len(e.fibers) != 0 {
		t.Fatal("unmapped caller stack accepted")
	}
	call("init", 0x1000)
	call("setguardsize", 0x1000, ^uint64(0))
	if call("create", 0x1100, 0x1000, 0x9999, 0) != 22 {
		t.Fatal("overflow guard accepted")
	}
	call("init", 0x1000)
	b.failMap = true
	if call("create", 0x1100, 0x1000, 0x9999, 0) != 11 || len(e.fibers) != 0 || len(e.mem.Regions()) != 1 {
		t.Fatal("failed map published/leaked")
	}
	b.failMap = false
	b.failWrite = true
	if call("create", 0x1100, 0x1000, 0x9999, 0) != 11 || len(e.fibers) != 0 || len(e.mem.Regions()) != 1 {
		t.Fatal("TLS init failure published/leaked")
	}
}
