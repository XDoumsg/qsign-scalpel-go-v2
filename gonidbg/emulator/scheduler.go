package emulator

import (
	"encoding/binary"
	"fmt"
	"os"

	"github.com/sisi0318/gonidbg/dvm"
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
	fsJoining                    // waiting for another pthread's result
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
	sysNRexit                  = 93
	sysNRsetTidAddress         = 96
	sysNRfutex                 = 98
	sysNRnanosleep             = 101
	sysNRclockNanosleep        = 115
	sysNRclone                 = 220
	sysNRppoll                 = 73
	futexOpWait                = 0
	futexOpWake                = 1
	futexOpWaitBitset          = 9
	futexOpWakeBitset          = 10
	futexBitsetMatchAny uint32 = 0xffffffff
	errnoEAGAIN         int64  = 11
	errnoEINVAL         int64  = 22
)

// fiber is one guest thread spawned via pthread_create.
type fiber struct {
	poll *pendingPoll
	ownedMaps        []ownedThreadMap // host pthread mappings only; never caller-owned stack/TLS
	result           uint64
	failure          error
	detached, reaped bool
	joiner           *threadJoin
	joining          *threadJoin
	exceptionPending bool
	exception        *dvm.Object
	localRefs        *dvm.LocalRefState
	clearChildTID    uint64
	id               int
	routine          uint64         // start_routine
	arg              uint64         // its argument
	tid              int            // Linux-style thread id reported to guest syscalls
	tls              uint64         // independent TLS slots and pthread storage
	errno            uint64         // dedicated host __errno()/kernel errno slot
	sp               uint64         // dedicated stack top
	started          bool           // false until first run
	ctx              emu.CPUContext // saved full CPU context while suspended
	state            fiberState
	waitAddr         uint64            // futex uaddr it parked on
	waitBitset       uint32            // waiter selection mask; plain WAIT uses MATCH_ANY
	slices           int               // slices consumed (budget)
	sleepRun         int               // consecutive sleep yields from watchdog-style loops
	phdrSnapshots    map[uint64]uint64 // PHDR snapshots owned by this fiber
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
		errno:   e.Alloc(4, emu.ProtRead|emu.ProtWrite),
		sp:      base + fiberStackSize - 0x200, // 16-aligned, headroom
		state:   fsRunnable,
	}
	f.tls = e.Alloc(tlsSize, emu.ProtRead|emu.ProtWrite)
	_ = putU64(e.be, f.tls, f.tls)
	_ = putU64(e.be, f.tls+8, f.tls+0x1000)
	// Preserve the process stack guard, not mutable per-thread TLS slots.
	if guard, err := e.be.MemRead(tlsBase+40, 8); err == nil {
		_ = e.be.MemWrite(f.tls+40, guard)
	}
	if e.kctx != nil {
		e.kctx.InheritThreadState(e.currentThreadID(), f.tid)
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

// mainThreadID is the tid of the main thread (no fiber running).
func (e *Emulator) mainThreadID() int {
	pid := e.cfg.Pid
	if pid == 0 {
		pid = defaultPid
	}
	return pid
}

// noteThreadSwitch records a guest thread boundary so measured guest work is
// charged to the thread that performed it. It is a no-op until the kernel
// context exists, and is harmless when the backend cannot measure guest work.
func (e *Emulator) noteThreadSwitch(owner, nextTID int) {
	if e.kctx != nil {
		e.kctx.SyncGuestWork(owner, nextTID)
	}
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
	if e.kctx != nil && e.kctx.Exited {
		return 0, fmt.Errorf("guest process exited(%d)", e.kctx.ExitCode)
	}
	e.wakePollFibers()
	e.wakeSleepingFibers()
	if !e.anyRunnable() && !e.waitPollDeadline() {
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
		e.wakePollFibers()
		if e.mainPoll != nil && e.checkPoll(e.mainPoll) { break }
		if !progressed && !e.waitPollDeadline() {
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
	previousTLS, tlsErr := e.be.RegRead(emu.RegTPIDR_EL0)
	if tlsErr != nil {
		return tlsErr
	}
	defer func() { _ = e.be.RegWrite(emu.RegTPIDR_EL0, previousTLS) }()
	// Charge the guest CPU work performed since the previous boundary to the
	// thread that performed it, before this slice starts running. Every switch
	// goes through here, so a thread is billed only for its own execution; the
	// CPU clocks would otherwise over-charge whichever thread happened to ask.
	e.noteThreadSwitch(e.currentThreadID(), f.tid)
	e.curFiber = f
	// Registered before the VM defer so thread cleanup runs after restoring main.
	defer func() {
		if f.state == fsDone {
			e.finishFiber(f)
		}
	}()
	// Leaving the slice returns control to the main thread, so its accumulated
	// work is charged too and the owner becomes the main thread again.
	defer func() { e.noteThreadSwitch(f.tid, e.mainThreadID()) }()
	if e.vm != nil {
		previousRefs := e.vm.SwapLocalRefState(f.localRefs)
		defer func() { f.localRefs = e.vm.SwapLocalRefState(previousRefs) }()
		previousPending, previousException := e.vm.ExceptionCheck(), e.vm.ExceptionOccurred()
		e.vm.ExceptionClear()
		if f.exceptionPending {
			e.vm.ThrowException(f.exception)
		}
		defer func() {
			f.exceptionPending, f.exception = e.vm.ExceptionCheck(), e.vm.ExceptionOccurred()
			e.vm.ExceptionClear()
			if previousPending {
				e.vm.ThrowException(previousException)
			}
		}()
	}
	if e.kctx != nil {
		previousErrno := e.kctx.ErrnoAddr
		e.kctx.ErrnoAddr = e.currentErrnoAddr()
		defer func() { e.kctx.ErrnoAddr = previousErrno }()
	}
	e.yieldReason = yieldNone
	e.threadCap, e.threadOps = fiberSliceCap, 0
	e.scCount = 0 // per-slice runaway budget
	defer func() { e.curFiber = nil; e.threadCap = 0 }()

	if f.joining != nil && f.joining.target.state != fsDone {
		return fmt.Errorf("scheduler: join target still running")
	}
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

	if f.poll != nil {
		_ = e.be.RegWrite(emu.RegX0, uint64(f.poll.result))
		f.poll = nil
	}
	if f.joining != nil {
		_ = e.be.RegWrite(emu.RegX0, e.completeJoin(f.joining))
		f.joining = nil
	}
	if f.tls != 0 {
		if err := e.be.RegWrite(emu.RegTPIDR_EL0, f.tls); err != nil {
			return err
		}
	}
	_ = e.be.RegWrite(emu.RegPC, startPC)
	e.deliverPendingSignal()
	startPC, _ = e.be.RegRead(emu.RegPC)
	if err := e.be.Start(startPC, sentinel); err != nil {
		if e.cfg.Verbose {
			fmt.Printf("[sched] fiber %d fault: %v\n", f.id, err)
		}
		threadTracef("fault fiber=%d pc=0x%x err=%v\n", f.id, startPC, err)
		f.failure = err
		f.state = fsDone // retained as an unsuccessful join result
		return nil
	}
	if exited, code := e.GuestExited(); exited {
		return fmt.Errorf("guest exit_group(%d) in fiber %d", code, f.id)
	}

	if f.state == fsDone { // SYS_exit stopped this worker before its return sentinel.
		return nil
	}
	if pc, _ := e.be.RegRead(emu.RegPC); pc == sentinel {
		f.result, _ = e.be.RegRead(emu.RegX0)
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
	if f.poll != nil {
		f.state = fsWaiting
		f.sleepRun = 0
	} else if f.joining != nil {
		f.state = fsJoining
	} else if e.yieldReason == yieldFutexWait {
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

// finishFiber runs only after the main VM state has been restored. It releases
// thread bookkeeping and set_tid_address registrations. Clone flag registration
// and pthread join return values still require separate handling.
func (e *Emulator) finishFiber(f *fiber) {
	// curFiber has already been restored; use the explicit owner, never sweep
	// snapshots belonging to main or another suspended callback.
	for ptr, size := range f.phdrSnapshots {
		if e.releasePHDRSnapshot(e.be, ptr, size) {
			delete(f.phdrSnapshots, ptr)
		}
	}
	f.state = fsDone
	f.waitAddr, f.waitBitset = 0, 0
	f.exceptionPending, f.exception = false, nil
	if f.ctx != nil {
		_ = f.ctx.Free()
		f.ctx = nil
	}
	if e.kctx != nil {
		if e.kctx.ClearChildTID(f.clearChildTID) {
			e.wakeFutex(f.clearChildTID, 1, futexBitsetMatchAny)
		}
		e.kctx.ReleaseRobustList(f.tid, func(addr uint64) { e.wakeFutex(addr, 1, futexBitsetMatchAny) })
		e.kctx.ForgetThreadState(f.tid)
	}
	f.clearChildTID = 0
	e.releaseThreadMaps(f)
	if f.detached {
		f.reaped = true
	}
	for _, waiter := range e.fibers {
		if waiter.joining != nil && waiter.joining.target == f && waiter.state == fsJoining {
			waiter.state = fsRunnable
		}
	}
	if e.vm != nil && f.localRefs != nil {
		e.vm.ClearLocalRefState(f.localRefs)
		f.localRefs = nil
	}
}

// wakeFutex resumes at most maxWake waiters on uaddr whose masks intersect bitset.
func (e *Emulator) wakeFutex(uaddr uint64, maxWake int32, bitset uint32) int {
	n := 0
	for _, f := range e.fibers {
		if n >= int(maxWake) {
			break
		}
		if f.state == fsWaiting && f.waitAddr == uaddr && f.waitBitset&bitset != 0 {
			f.state = fsRunnable
			f.waitAddr, f.waitBitset = 0, 0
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
	case sysNRsetTidAddress:
		if e.curFiber == nil {
			args := syscallArgs(b)
			e.mainClearChildTID = args[0]
			_ = b.RegWrite(emu.RegX0, uint64(e.currentThreadID()))
			e.traceHandledSyscall(num, args, int64(e.currentThreadID()))
			return true
		}
		args := syscallArgs(b)
		e.curFiber.clearChildTID = args[0]
		_ = b.RegWrite(emu.RegX0, uint64(e.curFiber.tid))
		e.traceHandledSyscall(num, args, int64(e.curFiber.tid))
		return true
	case sysNRexit:
		if e.curFiber == nil {
			args := syscallArgs(b)
			e.exitMainThread()
			e.traceHandledSyscall(num, args, 0)
			_ = b.Stop()
			return true
		}
		args := syscallArgs(b)
		e.curFiber.state = fsDone
		e.traceHandledSyscall(num, args, 0)
		threadTracef("exit fiber=%d code=%d\n", e.curFiber.id, int32(args[0]))
		_ = b.Stop()
		return true
	case sysNRfutex:
		args := syscallArgs(b)
		uaddr, _ := b.RegRead(emu.RegX0)
		op, _ := b.RegRead(emu.RegX1)
		cmd := op &^ uint64(128|256) // FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME
		bitset := futexBitsetMatchAny
		if cmd == futexOpWaitBitset || cmd == futexOpWakeBitset {
			bitset = uint32(args[5])
			if bitset == 0 {
				ret := -errnoEINVAL
				_ = b.RegWrite(emu.RegX0, uint64(ret))
				e.traceHandledSyscall(num, args, ret)
				return true
			}
		}
		switch cmd {
		case futexOpWake, futexOpWakeBitset:
			n := e.wakeFutex(uaddr, int32(args[2]), bitset)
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
				e.curFiber.waitBitset = bitset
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
		e.handleClone(b)
		return true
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
	case sysNRclone, sysNRnanosleep, sysNRclockNanosleep:
		e.yieldReason = yieldSleep
		e.traceSchedSyscall(b, "sched sleep")
		_ = b.Stop()
	}
}
