package emulator

import (
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"github.com/sisi0318/gonidbg/internal/memory"
)

// testFiberBackend is a minimal Backend good enough to run a fiber slice.
type testFiberBackend struct {
	regs  map[emu.Reg]uint64
	start func()
}

func (b *testFiberBackend) RegRead(r emu.Reg) (uint64, error) {
	if b.regs == nil {
		return 0, nil
	}
	return b.regs[r], nil
}
func (b *testFiberBackend) RegWrite(r emu.Reg, v uint64) error {
	if b.regs == nil {
		b.regs = map[emu.Reg]uint64{}
	}
	b.regs[r] = v
	return nil
}
func (b *testFiberBackend) ReadGPRegs() ([34]uint64, error)          { return [34]uint64{}, nil }
func (b *testFiberBackend) MemMap(uint64, uint64, int) error         { return nil }
func (b *testFiberBackend) MemUnmap(uint64, uint64) error            { return nil }
func (b *testFiberBackend) MemProtect(uint64, uint64, int) error     { return nil }
func (b *testFiberBackend) MemWrite(uint64, []byte) error            { return nil }
func (b *testFiberBackend) MemRead(uint64, uint64) ([]byte, error)   { return nil, nil }
func (b *testFiberBackend) HookCode(uint64, uint64, emu.CodeHookFunc) (emu.HookHandle, error) {
	return nil, nil
}
func (b *testFiberBackend) HookInterrupt(emu.InterruptHookFunc) (emu.HookHandle, error) {
	return nil, nil
}
func (b *testFiberBackend) HookMemInvalid(func(emu.Backend, int, uint64, int, int64) bool) (emu.HookHandle, error) {
	return nil, nil
}
func (b *testFiberBackend) HookMemWrite(uint64, uint64, func(emu.Backend, uint64, int, int64)) (emu.HookHandle, error) {
	return nil, nil
}
func (b *testFiberBackend) Start(uint64, uint64) error {
	// Behave like a guest thread that does a burst of work and then returns to
	// its sentinel, so the slice ends the way a real worker would.
	if b.start != nil {
		b.start()
	}
	return nil
}
func (b *testFiberBackend) StartCount(uint64, uint64, uint64) error { return nil }
func (b *testFiberBackend) Stop() error                             { return nil }
func (b *testFiberBackend) SaveContext() (emu.CPUContext, error)    { return nil, nil }
func (b *testFiberBackend) RestoreContext(emu.CPUContext) error     { return nil }
func (b *testFiberBackend) FlushCache() error                       { return nil }
func (b *testFiberBackend) Close() error                            { return nil }

// countingWorkerBackend reports guest work as a number the test controls.
type countingWorkerBackend struct {
	*testFiberBackend
	work uint64
}

func (b *countingWorkerBackend) GuestWork() (uint64, error) { return b.work, nil }
func (b *countingWorkerBackend) Unit() string               { return "instructions" }

// Work performed by a guest thread must be billed through the scheduler's own
// switch accounting, not by the caller remembering to record it.
//
// This drives runFiberSlice for real. That matters: an earlier version of this
// test called noteThreadSwitch directly, which proved the kernel's arithmetic but
// stayed green even with the scheduler's hooks disabled - it could not detect the
// exact failure it exists to catch. Running a real slice means removing the
// scheduler's hook now makes this test fail.
func TestThreadCPUTimeAttributionAcrossRealSlices(t *testing.T) {
	b := &countingWorkerBackend{testFiberBackend: &testFiberBackend{}}
	space := memory.NewSpace()
	if err := space.Map(0x1000, 0x4000, 3, "test"); err != nil {
		t.Fatal(err)
	}
	e := &Emulator{be: b, mem: space, cfg: Config{Pid: 77}}
	e.kctx = &kernel.Context{B: b, Mem: space, Pid: 77, CurrentTID: e.currentThreadID}

	main := e.currentThreadID() // 77
	// The scheduler records the running thread; nothing may infer it from the
	// order in which clocks are read.
	e.kctx.SyncGuestWork(main, main)

	// Main thread runs first: 100 units.
	b.work += 100
	if _, process, ok := e.kctx.GuestCPU(main); !ok || process != 100 {
		t.Fatalf("main thread work: process=%d ok=%v, want 100", process, ok)
	}

	// A real worker fiber runs a slice and performs 250 units of guest work.
	worker := 200
	f := &fiber{id: 1, tid: worker, routine: 0x1000, sp: 0x2000, state: fsRunnable}
	b.start = func() { b.work += 250 }
	if err := e.runFiberSlice(f); err != nil {
		t.Fatalf("runFiberSlice: %v", err)
	}

	wThread, wProcess, ok := e.kctx.GuestCPU(worker)
	if !ok {
		t.Fatal("no measurement after the worker ran")
	}
	if wThread != 250 {
		t.Fatalf("worker CPU = %d, want 250 (the scheduler must bill it to the fiber)", wThread)
	}
	if wProcess != 350 {
		t.Fatalf("process CPU = %d, want 350", wProcess)
	}

	// Main must still show exactly its own 100, not the worker's work.
	mThread, _, _ := e.kctx.GuestCPU(main)
	if mThread != 100 {
		t.Fatalf("main thread CPU = %d, want 100 (it must not be billed for the worker's work)", mThread)
	}
}

// A thread that has never run must report zero, not inherit the process total.
func TestUnrunThreadReportsZero(t *testing.T) {
	b := &countingWorkerBackend{testFiberBackend: &testFiberBackend{}}
	space := memory.NewSpace()
	if err := space.Map(0x1000, 0x4000, 3, "test"); err != nil {
		t.Fatal(err)
	}
	e := &Emulator{be: b, mem: space, cfg: Config{Pid: 77}}
	e.kctx = &kernel.Context{B: b, Mem: space, Pid: 77, CurrentTID: e.currentThreadID}

	b.work += 500
	if _, process, _ := e.kctx.GuestCPU(e.currentThreadID()); process != 500 {
		t.Fatalf("process = %d, want 500", process)
	}
	if got, _, _ := e.kctx.GuestCPU(999); got != 0 {
		t.Fatalf("thread 999 that never ran reports %d, want 0", got)
	}
}
