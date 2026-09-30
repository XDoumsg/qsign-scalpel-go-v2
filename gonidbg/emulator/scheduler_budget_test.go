package emulator

import (
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"testing"
)

type schedulerTestContext struct{ freed bool }

func (c *schedulerTestContext) Free() error { c.freed = true; return nil }

type schedulerTestBackend struct {
	emu.Backend
	starts int
}

func (b *schedulerTestBackend) SaveContext() (emu.CPUContext, error) {
	return &schedulerTestContext{}, nil
}
func (b *schedulerTestBackend) RestoreContext(emu.CPUContext) error { return nil }
func (b *schedulerTestBackend) RegRead(emu.Reg) (uint64, error)     { return 0x1000, nil }
func (b *schedulerTestBackend) RegWrite(emu.Reg, uint64) error      { return nil }
func (b *schedulerTestBackend) Start(uint64, uint64) error          { b.starts++; return nil }

func TestWorkerSurvivesLifetimeSliceBudget(t *testing.T) {
	b := &schedulerTestBackend{}
	saved := &schedulerTestContext{}
	f := &fiber{started: true, ctx: saved, state: fsRunnable, slices: fiberMaxSlices}
	e := &Emulator{be: b, fibers: []*fiber{f}, kctx: &kernel.Context{}}
	for i := 0; i < fiberMaxSlices*3; i++ {
		n, err := e.RunThreads()
		if err != nil || n != 1 {
			t.Fatalf("pass %d: slices=%d err=%v", i, n, err)
		}
		if f.ctx == nil || f.state == fsParked {
			t.Fatalf("live worker destroyed at pass %d", i)
		}
	}
	if b.starts != fiberMaxSlices*3 {
		t.Fatalf("starts=%d", b.starts)
	}
}
