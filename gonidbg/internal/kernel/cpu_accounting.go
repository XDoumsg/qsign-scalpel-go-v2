package kernel

import (
	"time"

	"github.com/sisi0318/gonidbg/internal/emu"
)

// Guest CPU accounting.
//
// clock_gettime(CLOCK_PROCESS/THREAD_CPUTIME_ID), times() and getrusage() all
// report time the guest spent running, so they must be driven by a measurement
// of guest work — never by host elapsed time. A guest that blocks on I/O or
// sleeps consumes no CPU, and a host clock would report the opposite.
//
// The measurement comes from the emulator backend (emu.WorkCounter), which
// accumulates work as the guest actually executes it. Each backend reports
// whatever it can really measure, and the unit is carried alongside the count:
//
//   - unicorn counts executed instructions exactly (one C hook per translation
//     block, where block size / 4 is the instruction count for fixed-width A64).
//   - dynarmic accumulates its own cycle model and reports cycles.
//   - hypervisor runs guest code natively and never observes individual
//     instructions, so it reports nothing and CPU time stays at the explicit
//     zero model rather than being invented.
//
// Work is charged to threads so THREAD_CPUTIME_ID means something. A single
// engine runs one guest thread at a time and only switches where the kernel
// sees, so the work accumulated between two boundaries was performed entirely
// by the thread that was running during it. SyncGuestWork is given that thread
// explicitly, so the caller states who did the work rather than relying on
// state that has already changed.

const (
	// virtualCPUHz is the assumed virtual core clock used to turn measured work
	// into a duration. It is a fixed property of the virtual device, not a host
	// measurement: the same guest doing the same work yields the same CPU time
	// on every machine and under every load.
	virtualCPUHz = 1_000_000_000

	// nsPerWorkUnit converts one unit of measured work into nanoseconds at
	// virtualCPUHz. 1 GHz means one unit is one nanosecond, so the arithmetic is
	// exact and the model is easy to state: the virtual core retires one unit of
	// work per cycle.
	nsPerWorkUnit = 1_000_000_000 / virtualCPUHz
)

// cpuAccount accumulates guest work and attributes it to guest threads.
type cpuAccount struct {
	// work is the per-thread total of measured work units, keyed by guest tid.
	work map[int]uint64
	// total is the sum over all threads, kept separately so process CPU time does
	// not depend on which threads are still alive (a finished thread's work must
	// stay counted).
	total uint64
	// seen is the backend counter at the last accounting boundary; running is the
	// thread that was executing while the un-accounted delta accumulated, so a
	// later query charges that work to the thread that did it.
	seen    uint64
	running int
	// bound records whether a measurement has been taken, so seen is meaningful.
	// A backend with no WorkCounter leaves this false and every CPU clock reads
	// zero rather than a fabricated value.
	bound bool
	// unit is the backend's unit name, retained for evidence.
	unit string
}

// workCounter returns the backend's work counter, if it can measure at all.
func (c *Context) workCounter() (emu.WorkCounter, bool) {
	if c.B == nil {
		return nil, false
	}
	wc, ok := c.B.(emu.WorkCounter)
	return wc, ok
}

// SyncGuestWork charges the work performed since the previous boundary to owner,
// the thread that performed it, and records that next is now the running thread.
//
// Callers must pass the outgoing thread as owner: at a guest thread switch that
// is the thread being suspended, and at a CPU-clock query it is the calling
// thread. Getting this from live state instead would be wrong at exactly the
// boundary it has to be right, because by then the running thread has changed.
func (c *Context) SyncGuestWork(owner, next int) {
	wc, ok := c.workCounter()
	if !ok {
		return
	}
	now, err := wc.GuestWork()
	if err != nil {
		// A backend that cannot produce a trustworthy count must keep its last
		// trusted measurement rather than advancing on a guess.
		return
	}
	if c.cpu.work == nil {
		c.cpu.work = map[int]uint64{}
	}
	if !c.cpu.bound {
		c.cpu.bound = true
		c.cpu.unit = wc.Unit()
		// The backend counter starts at zero when the engine is created, so
		// everything measured so far was performed by owner. Starting the
		// baseline at zero (rather than at the first observed count) keeps that
		// work instead of discarding the guest's startup execution.
	}
	// A counter that moved backwards would mean the engine was reset or that the
	// value wrapped; charging the difference would attribute a colossal amount of
	// work to one thread. Re-baseline instead and charge nothing for the jump.
	if now < c.cpu.seen {
		c.cpu.seen = now
		c.cpu.running = next
		return
	}
	delta := now - c.cpu.seen
	c.cpu.seen = now
	if delta > 0 {
		c.cpu.work[owner] += delta
		c.cpu.total += delta
	}
	c.cpu.running = next
}

// ChargePendingWork folds in everything executed since the last boundary,
// attributing it to the thread that actually ran during it.
//
// This must not use the querying thread as the owner. The scheduler settles the
// account at every switch, so by the time anyone reads a clock the running thread
// is already recorded; billing the pending delta to the caller instead would let
// the order of queries decide who pays, and would silently undo the scheduler's
// attribution whenever a thread other than the one that ran asked first.
func (c *Context) ChargePendingWork() {
	c.SyncGuestWork(c.cpu.running, c.cpu.running)
}

// guestCPUMeasurements returns the measured work for one thread and for the
// whole process, plus whether measurement is available at all.
func (c *Context) guestCPUMeasurements(tid int) (thread, process uint64, ok bool) {
	if _, has := c.workCounter(); !has {
		return 0, 0, false
	}
	// Fold in everything executed since the last boundary, charging it to the
	// thread that actually ran rather than to whoever is asking.
	c.ChargePendingWork()
	if !c.cpu.bound {
		return 0, 0, false
	}
	return c.cpu.work[tid], c.cpu.total, true
}

// guestCPUTime returns the process or thread CPU time as a duration. ok is false
// when the backend cannot measure guest work; callers then keep the explicit
// zero model instead of substituting host time.
func (c *Context) guestCPUTime(tid int, thread bool) (time.Duration, bool) {
	t, p, ok := c.guestCPUMeasurements(tid)
	if !ok {
		return 0, false
	}
	units := p
	if thread {
		units = t
	}
	return time.Duration(units * nsPerWorkUnit), true
}

// GuestCPUUnit reports the backend's work unit ("" when it cannot measure).
// Exposed for diagnostics and evidence so a reported CPU time can always be
// traced back to what was actually measured.
func (c *Context) GuestCPUUnit() string {
	wc, ok := c.workCounter()
	if !ok {
		return ""
	}
	if c.cpu.unit == "" {
		c.cpu.unit = wc.Unit()
	}
	return c.cpu.unit
}

// GuestCPU reports the measured guest work for one thread and for the whole
// process, in the backend's unit, plus whether measurement is available at all.
//
// It exists so callers outside the kernel (diagnostics, evidence collection and
// integration tests) can observe the same account the CPU clocks report, rather
// than re-deriving it. ok is false when the backend cannot measure guest work;
// the counts are then zero and must not be interpreted as "no work happened".
func (c *Context) GuestCPU(tid int) (thread, process uint64, ok bool) {
	return c.guestCPUMeasurements(tid)
}
