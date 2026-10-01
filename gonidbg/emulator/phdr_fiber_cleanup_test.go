package emulator

import (
	"errors"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
)

func (b *phdrCleanupBackend) SaveContext() (emu.CPUContext, error) {
	return &schedulerTestContext{}, nil
}
func (b *phdrCleanupBackend) RestoreContext(emu.CPUContext) error { return nil }
func (b *phdrCleanupBackend) Stop() error                         { return nil }

func TestPHDRFiberFinishOwnership(t *testing.T) {
	for _, mode := range []string{"return", "exit", "fault"} {
		t.Run(mode, func(t *testing.T) {
			e, b := newPHDRCleanupEmulator()
			e.kctx = &kernel.Context{}
			f, other := &fiber{}, &fiber{}
			e.fibers = []*fiber{f, other}
			snapshot := func() uint64 { hostPHDRSnapshot(e, b); return b.regs[emu.RegX0] }
			e.phdrCallSnapshots = make(map[uint64]uint64)
			mainPtr := snapshot()
			e.curFiber = other
			otherPtr := snapshot()
			e.curFiber = nil
			var ptrs []uint64
			b.start = func(uint64) error {
				// Nested callback snapshots share fiber lifetime, including across yields.
				if len(ptrs) == 0 {
					ptrs = append(ptrs, snapshot(), snapshot())
					b.regs[emu.RegPC] = 0x1234
					return nil
				}
				switch mode {
				case "return":
					b.regs[emu.RegPC] = sentinel
				case "exit":
					e.handleSchedSyscall(b, sysNRexit)
				case "fault":
					return errors.New("callback fault")
				}
				return nil
			}
			if err := e.runFiberSlice(f); err != nil {
				t.Fatal(err)
			}
			if f.state == fsDone || len(f.phdrSnapshots) != 2 {
				t.Fatal("yield lost ownership")
			}
			for _, ptr := range ptrs {
				if _, ok := e.mem.Find(ptr); !ok {
					t.Fatal("yield released snapshot")
				}
			}
			if err := e.runFiberSlice(f); err != nil {
				t.Fatal(err)
			}
			if f.state != fsDone || len(f.phdrSnapshots) != 0 {
				t.Fatal("finish retained ownership")
			}
			for _, ptr := range ptrs {
				if _, ok := e.mem.Find(ptr); ok {
					t.Fatal("finish leaked snapshot")
				}
			}
			for _, ptr := range []uint64{mainPtr, otherPtr} {
				if _, ok := e.mem.Find(ptr); !ok {
					t.Fatal("finish released another owner")
				}
			}
			if len(e.phdrCallSnapshots) != 1 || len(other.phdrSnapshots) != 1 {
				t.Fatal("finish altered other ledgers")
			}
			e.finishFiber(f)
			if len(b.unmapped) != 2 {
				t.Fatal("repeated finish unmapped twice")
			}
		})
	}
}

func TestPHDRFiberFailedUnmapRetry(t *testing.T) {
	for _, retry := range []string{"finish", "release"} {
		t.Run(retry, func(t *testing.T) {
			e, b := newPHDRCleanupEmulator()
			f := &fiber{}
			e.fibers = []*fiber{f}
			e.curFiber = f
			hostPHDRSnapshot(e, b)
			ptr := b.regs[emu.RegX0]
			e.curFiber = nil
			b.unmapErr = errors.New("unmap failed")
			e.finishFiber(f)
			if _, ok := e.mem.Find(ptr); !ok || len(f.phdrSnapshots) != 1 {
				t.Fatal("failed unmap lost ledger")
			}
			b.unmapErr = nil
			if retry == "finish" {
				e.finishFiber(f)
			} else {
				b.regs[emu.RegX0], b.regs[emu.RegX1] = 42, ptr
				hostPHDRRelease(e, b)
				if b.regs[emu.RegX0] != 42 {
					t.Fatal("release altered result")
				}
			}
			if _, ok := e.mem.Find(ptr); ok || len(f.phdrSnapshots) != 0 {
				t.Fatal("retry retained ledger")
			}
		})
	}
}

func TestPHDRFiberNormalReleaseRemovesOwnership(t *testing.T) {
	e, b := newPHDRCleanupEmulator()
	f := &fiber{}
	e.curFiber = f
	hostPHDRSnapshot(e, b)
	b.regs[emu.RegX1] = b.regs[emu.RegX0]
	hostPHDRRelease(e, b)
	if len(f.phdrSnapshots) != 0 {
		t.Fatal("release retained fiber ownership")
	}
	e.curFiber = nil
	e.finishFiber(f)
	if len(b.unmapped) != 1 {
		t.Fatal("finish double unmapped released snapshot")
	}
}
