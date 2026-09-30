package emulator

import (
	"encoding/binary"
	"fmt"
	"os"

	"github.com/sisi0318/gonidbg/internal/emu"
)

// This file is gonidbg's cooperative thread scheduler — the green-thread runtime
// that lets the guest's pthread_create'd threads actually run. We can't run
// guest threads concurrently (one CPU engine, no nested Start), so instead each
// thread is a fiber with its own stack and a saved CPU context; the scheduler
// runs them in interleaved slices, switching at yield points (futex wait,
// nanosleep) or when a slice's instruction budget is spent, and resumes them
// later from their saved context. This is what lets a daemon thread (a detection
// watchdog, the token fetcher) make real progress instead of being cut off.
//
// The "main" thread (a top-level CallFunc from Go) is not a fiber; the scheduler
// runs between main calls (via RunThreads) and snapshots/restores the main CPU
// state around the fiber slices so the main thread's stack/registers survive.

const (
	fiberStackSize = 0x100000 // 1 MiB guest stack per fiber
	fiberSliceCap  = 20000    // serviced syscalls per slice before preemption
	fiberMaxSlices = 80       // cap slices per fiber per scheduling pass
	// Watchdog loops that repeatedly nanosleep can otherwise dominate the
	// cooperative scheduler before the detector thread reaches its proc probes.
	fiberSleepParkThreshold = 4
	schedMaxRounds          = 100000 // safety bound on scheduler rounds
)

// fiberState tracks where a fiber is in its lifecycle.
type fiberState int

const (
	fsRunnable fiberState = iota // fresh, or resumable now
	fsWaiting                    // parked on a futex uaddr (only a wake resumes it)
	fsSleeping                   // yielded (nanosleep/preempt); runnable next round
	fsParked                     // slice budget spent; only a futex wake resumes it
	fsDone                       // returned
)

// yield reasons set by the interrupt handler when a fiber slice stops.
const (
	yieldNone = iota
	yieldPreempt
	yieldFutexWait
	yieldSleep
)

// AArch64 syscall numbers the scheduler intercepts to drive switching.
const (
	sysNRfutex                = 98
	sysNRnanosleep            = 101
	sysNRclockNanosleep       = 115
	sysNRclone                = 220
	sysNRppoll                = 73
	futexOpWait               = 0
	futexOpWake               = 1
	futexOpWaitBitset         = 9
	errnoEAGAIN         int64 = 11
)

// fiber is one guest thread spawned via pthread_create.
type fiber struct {
	id       int
	routine  uint64         // start_routine
	arg      uint64         // its argument
	tid      int            // Linux-style thread id reported to guest syscalls
	sp       uint64         // dedicated stack top
	started  bool           // false until first run
	ctx      emu.CPUContext // saved full CPU context while suspended
	state    fiberState
	waitAddr uint64 // futex uaddr it parked on
	slices   int    // slices consumed (budget)
	sleepRun int    // consecutive sleep yields from watchdog-style loops
}

func threadTracef(format string, args ...any) {
	path := os.Getenv("GONIDBG_THREAD_TRACE")
	if path == "" {
		return
	}
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		_, _ = fmt.Fprintf(f, format, args...)
		_ = f.Close()
	}
}

// cloneThread handles clone(CLONE_VM|CLONE_THREAD). Bionic puts the child
// entry in x1 and its argument in x3; the child runs as a cooperative fiber.
func (e *Emulator) cloneThread(_, stack, arg uint64) (int, bool) {
	if e == nil || stack == 0 {
		return 0, false
	}
	entry, err := readU64(e.be, stack)
	if err != nil || entry == 0 {
		return 0, false
	}
	f := e.newFiber(entry, arg)
	return f.tid, true
}

func readU64(b emu.Backend, addr uint64) (uint64, error) {
	data, err := b.MemRead(addr, 8)
	if err != nil || len(data) < 8 {
		return 0, err
	}
	return binary.LittleEndian.Uint64(data), nil
}

// newFiber registers a pthread_create'd start routine as a runnable fiber with
// its own stack. It runs on the next RunThreads.
func (e *Emulator) newFiber(routine, arg uint64) *fiber {
	e.nextFiberID++
	base := e.Alloc(fiberStackSize, emu.ProtRead|emu.ProtWrite)
	f := &fiber{
		id:      e.nextFiberID,
		routine: routine,
		arg:     arg,
		tid:     e.threadIDForFiber(e.nextFiberID),
		sp:      base + fiberStackSize - 0x200, // 16-aligned, headroom
		state:   fsRunnable,
	}
	e.fibers = append(e.fibers, f)
	threadTracef("new fiber=%d tid=%d routine=0x%x sym=%q arg=0x%x sp=0x%x\n", f.id, f.tid, routine, e.NearestSym(routine), arg, f.sp)
	return f
}

func (e *Emulator) threadIDForFiber(id int) int {
	pid := e.cfg.Pid
	if pid == 0 {
		pid = defaultPid
	}
	return pid + id
}

func (e *Emulator) currentThreadID() int {
	if e.curFiber != nil {
		return e.curFiber.tid
	}
	pid := e.cfg.Pid
	if pid == 0 {
		pid = defaultPid
	}
	return pid
}

// PendingThreads reports how many fibers are not yet finished.
func (e *Emulator) PendingThreads() int {
	n := 0
	for _, f := range e.fibers {
		if f.state != fsDone {
			n++
		}
	}
	return n
}

// RunThreads runs all spawned fibers cooperatively until none can make progress
// (every fiber is done, or parked/waiting on a futex with no pending wake),
// interleaving slices and saving/restoring each fiber's full CPU context across
// yields. The main thread's CPU state is snapshotted and restored around the
// run, so a top-level call's stack/registers are unaffected. Returns the number
// of slices executed.
func (e *Emulator) RunThreads() (int, error) {
	e.wakeSleepingFibers()
	if !e.anyRunnable() {
		threadTracef("runthreads skipped pending=%d runnable=false\n", e.PendingThreads())
		return 0, nil
	}
	threadTracef("runthreads begin pending=%d fibers=%d\n", e.PendingThreads(), len(e.fibers))
	// Preserve the main thread's full register state across the fiber slices.
	mainCtx, err := e.be.SaveContext()
	if err != nil {
		return 0, fmt.Errorf("scheduler: save main context: %w", err)
	}
	defer func() {
		_ = e.be.RestoreContext(mainCtx)
		_ = mainCtx.Free()
	}()

	ran := 0
	// Bound this scheduling pass, not the lifetime of a guest thread. Native
	// workers survive many signatures and must retain their saved context.
	slicesThisPass := make(map[*fiber]int)
	for round := 0; round < schedMaxRounds; round++ {
		progressed := false
		for _, f := range e.fibers {
			if f.state != fsRunnable {
				continue
			}
			if slicesThisPass[f] >= fiberMaxSlices {
				continue
			}
			if err := e.runFiberSlice(f); err != nil {
				return ran, err
			}
			slicesThisPass[f]++
			ran++
			progressed = true
		}
		if !progressed {
			break
		}
	}
	threadTracef("runthreads end ran=%d pending=%d\n", ran, e.PendingThreads())
	return ran, nil
}

// RunThreadSlices runs the cooperative scheduler for up to n rounds.
func (e *Emulator) RunThreadSlices(n int) (int, error) {
	if n <= 0 {
		return 0, nil
	}
	ran := 0
	for i := 0; i < n; i++ {
		threadTracef("runslices round=%d/%d\n", i+1, n)
		more, err := e.RunThreads()
		ran += more
		if err != nil {
			return ran, err
		}
		if more == 0 {
			break
		}
	}
	return ran, nil
}

func (e *Emulator) anyRunnable() bool {
	for _, f := range e.fibers {
		if f.state == fsRunnable {
			return true
		}
	}
	return false
}

func (e *Emulator) wakeSleepingFibers() {
	for _, f := range e.fibers {
		if f.state == fsSleeping {
			f.state = fsRunnable
		}
	}
}

func (e *Emulator) parkFiber(f *fiber) {
	f.state = fsParked
	if f.ctx != nil {
		_ = f.ctx.Free()
		f.ctx = nil
	}
}

// runFiberSlice runs one fiber for up to one slice (until it yields, returns, or
// the slice budget is spent), then snapshots it for later resumption.
func (e *Emulator) runFiberSlice(f *fiber) error {
	e.curFiber = f
	e.yieldReason = yieldNone
	e.threadCap, e.threadOps = fiberSliceCap, 0
	e.scCount = 0 // per-slice runaway budget
	defer func() { e.curFiber = nil; e.threadCap = 0 }()

	startPC := f.routine
	if !f.started {
		if err := e.be.RegWrite(emu.RegSP, f.sp); err != nil {
			return err
		}
		_ = e.be.RegWrite(emu.RegX0, f.arg)
		_ = e.be.RegWrite(emu.RegLR, sentinel)
		f.started = true
		threadTracef("start fiber=%d pc=0x%x sym=%q arg=0x%x\n", f.id, startPC, e.NearestSym(startPC), f.arg)
	} else {
		if err := e.be.RestoreContext(f.ctx); err != nil { // can't resume -> drop it
			_ = f.ctx.Free()
			f.ctx = nil
			f.state = fsParked
			return nil
		}
		_ = f.ctx.Free()
		f.ctx = nil
		startPC, _ = e.be.RegRead(emu.RegPC)
		threadTracef("resume fiber=%d pc=0x%x sym=%q state=%d slices=%d\n", f.id, startPC, e.NearestSym(startPC), f.state, f.slices)
	}

	if err := e.be.Start(startPC, sentinel); err != nil {
		if e.cfg.Verbose {
			fmt.Printf("[sched] fiber %d fault: %v\n", f.id, err)
		}
		threadTracef("fault fiber=%d pc=0x%x err=%v\n", f.id, startPC, err)
		f.state = fsDone // a fault in a worker thread shouldn't kill the process
		return nil
	}
	if exited, code := e.GuestExited(); exited {
		return fmt.Errorf("guest exit_group(%d) in fiber %d", code, f.id)
	}

	if pc, _ := e.be.RegRead(emu.RegPC); pc == sentinel {
		f.state = fsDone
		threadTracef("done fiber=%d slices=%d\n", f.id, f.slices)
		return nil
	}
	// Yielded mid-execution — snapshot so we can resume from exactly here.
	ctx, err := e.be.SaveContext()
	if err != nil {
		f.state = fsParked // backend can't snapshot -> single-slice only
		return nil
	}
	f.ctx = ctx
	f.slices++
	if e.yieldReason == yieldFutexWait {
		f.state, f.waitAddr = fsWaiting, e.yieldAddr
		f.sleepRun = 0
	} else if e.yieldReason == yieldSleep {
		f.sleepRun++
		if f.sleepRun >= fiberSleepParkThreshold {
			f.state = fsParked
		} else {
			f.state = fsSleeping
		}
	} else {
		f.sleepRun = 0
		f.state = fsSleeping // preempt / nanosleep -> eligible again next round
	}
	pc, _ := e.be.RegRead(emu.RegPC)
	threadTracef("yield fiber=%d pc=0x%x sym=%q reason=%d state=%d wait=0x%x slices=%d ops=%d\n", f.id, pc, e.NearestSym(pc), e.yieldReason, f.state, f.waitAddr, f.slices, e.threadOps)
	return nil
}

// wakeFutex makes every fiber parked on uaddr runnable again; returns the count.
func (e *Emulator) wakeFutex(uaddr uint64) int {
	n := 0
	for _, f := range e.fibers {
		if (f.state == fsWaiting || f.state == fsParked) && f.waitAddr == uaddr {
			f.state = fsRunnable
			n++
		}
	}
	return n
}

func (e *Emulator) traceSchedSyscall(b emu.Backend, label string) {
	if os.Getenv("GONIDBG_THREAD_TRACE") == "" {
		return
	}
	pc, _ := b.RegRead(emu.RegPC)
	lr, _ := b.RegRead(emu.RegLR)
	x0, _ := b.RegRead(emu.RegX0)
	x1, _ := b.RegRead(emu.RegX1)
	x2, _ := b.RegRead(emu.RegX2)
	x3, _ := b.RegRead(emu.RegX3)
	threadTracef("%s fiber=%d pc=0x%x sym=%q lr=0x%x x0=0x%x x1=0x%x x2=0x%x x3=0x%x\n",
		label, e.currentFiberID(), pc, e.NearestSym(pc), lr, x0, x1, x2, x3)
}

func (e *Emulator) currentFiberID() int {
	if e.curFiber == nil {
		return 0
	}
	return e.curFiber.id
}

// handleSchedSyscall services the syscalls the scheduler cares about: futex
// wakes fibers on WAKE and parks only true WAIT callers. Sleep syscalls are
// traced through the normal kernel layer first; after the kernel writes the
// return value, afterKernelSyscallYield stops the current fiber at a clean
// syscall boundary so another fiber/main call can progress.
func (e *Emulator) handleSchedSyscall(b emu.Backend, num uint64) bool {
	switch num {
	case sysNRfutex:
		args := syscallArgs(b)
		uaddr, _ := b.RegRead(emu.RegX0)
		op, _ := b.RegRead(emu.RegX1)
		switch op & 0x7f {
		case futexOpWake:
			n := e.wakeFutex(uaddr)
			_ = b.RegWrite(emu.RegX0, uint64(n))
			e.traceHandledSyscall(num, args, int64(n))
			e.traceSchedSyscall(b, fmt.Sprintf("sched futex_wake woke=%d", n))
			if n > 0 && e.mainYieldThreadSlices() > 0 && e.curFiber == nil {
				e.mainYield = true
				_ = b.Stop()
			}
			return true
		case futexOpWait, futexOpWaitBitset:
			val, _ := b.RegRead(emu.RegX2)
			if old, ok := readGuestU32(b, uaddr); ok && old != uint32(val) {
				ret := uint64(0)
				ret -= uint64(errnoEAGAIN)
				_ = b.RegWrite(emu.RegX0, ret)
				e.traceHandledSyscall(num, args, -errnoEAGAIN)
				e.traceSchedSyscall(b, fmt.Sprintf("sched futex_wait eagain old=0x%x val=0x%x", old, uint32(val)))
				return true
			}
			_ = b.RegWrite(emu.RegX0, 0) // resume as if woken
			e.traceHandledSyscall(num, args, 0)
			if e.curFiber != nil {
				e.yieldReason, e.yieldAddr = yieldFutexWait, uaddr
				e.traceSchedSyscall(b, "sched futex_wait")
				_ = b.Stop()
			}
			return true
		default:
			_ = b.RegWrite(emu.RegX0, 0)
			e.traceHandledSyscall(num, args, 0)
			return true
		}
	case sysNRnanosleep, sysNRclockNanosleep:
		return false
	case sysNRclone:
		return false
	case sysNRppoll:
		return false
	}
	return false
}

func syscallArgs(b emu.Backend) [6]uint64 {
	var args [6]uint64
	for i, r := range []emu.Reg{emu.RegX0, emu.RegX1, emu.RegX2, emu.RegX3, emu.RegX4, emu.RegX5} {
		args[i], _ = b.RegRead(r)
	}
	return args
}

func (e *Emulator) traceHandledSyscall(num uint64, args [6]uint64, ret int64) {
	if e == nil || e.kctx == nil {
		return
	}
	e.kctx.TraceSyscall(num, args, ret)
}

func readGuestU32(b emu.Backend, addr uint64) (uint32, bool) {
	data, err := b.MemRead(addr, 4)
	if err != nil || len(data) < 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(data), true
}

func (e *Emulator) afterKernelSyscallYield(b emu.Backend, num uint64) {
	if e.curFiber == nil {
		return
	}
	switch num {
	case sysNRclone, sysNRppoll, sysNRnanosleep, sysNRclockNanosleep:
		e.yieldReason = yieldSleep
		e.traceSchedSyscall(b, "sched sleep")
		_ = b.Stop()
	}
}
