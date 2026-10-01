package emulator

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"testing"
)

type errnoMemoryBackend struct {
	schedulerTestBackend
	e     *Emulator
	regs  map[emu.Reg]uint64
	cells map[uint64][]byte
	run   func()
}

func (b *errnoMemoryBackend) RegRead(r emu.Reg) (uint64, error)  { return b.regs[r], nil }
func (b *errnoMemoryBackend) RegWrite(r emu.Reg, v uint64) error { b.regs[r] = v; return nil }
func (b *errnoMemoryBackend) MemWrite(a uint64, d []byte) error {
	b.cells[a] = append([]byte(nil), d...)
	return nil
}
func (b *errnoMemoryBackend) Start(uint64, uint64) error { b.run(); return nil }

func TestFiberErrnoValuesSurviveSwitches(t *testing.T) {
	t.Setenv("GONIDBG_CLEAR_ERRNO_ON_SUCCESS", "false")
	b := &errnoMemoryBackend{regs: map[emu.Reg]uint64{}, cells: map[uint64][]byte{}}
	e := &Emulator{be: b, errno: 0x1000, kctx: &kernel.Context{B: b, ErrnoAddr: 0x1000}}
	b.e = e
	b.MemWrite(0x1000, []byte{77, 0, 0, 0})
	a := &fiber{errno: 0x2000, started: true, ctx: &schedulerTestContext{}, state: fsRunnable}
	f := &fiber{errno: 0x3000, started: true, ctx: &schedulerTestContext{}, state: fsRunnable}
	for _, step := range []struct {
		f    *fiber
		fail bool
		want uint32
	}{{a, true, 22}, {f, false, 0}, {f, true, 22}, {a, false, 22}} {
		b.run = func() {
			hostErrno(e, b)
			if b.regs[emu.RegX0] != step.f.errno {
				t.Fatal("host errno selected wrong cell")
			}
			if step.fail {
				b.regs[emu.RegX8] = 113
				b.regs[emu.RegX0] = 999
			} else {
				b.regs[emu.RegX8] = 172
			}
			e.kctx.Dispatch()
			var got uint32
			if d := b.cells[step.f.errno]; len(d) == 4 {
				got = binary.LittleEndian.Uint32(d)
			}
			if got != step.want {
				t.Fatalf("errno=%d want=%d", got, step.want)
			}
		}
		if err := e.runFiberSlice(step.f); err != nil {
			t.Fatal(err)
		}
		if e.kctx.ErrnoAddr != 0x1000 || e.currentErrnoAddr() != 0x1000 {
			t.Fatal("main selection not restored")
		}
		if binary.LittleEndian.Uint32(b.cells[0x1000]) != 77 {
			t.Fatal("main errno corrupted")
		}
	}
}
