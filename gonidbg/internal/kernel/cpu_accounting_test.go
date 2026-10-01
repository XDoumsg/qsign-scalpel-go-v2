package kernel

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/sisi0318/gonidbg/internal/memory"
)

// errNoWork models a backend whose work counter fails.
var errNoWork = errors.New("work counter unavailable")

// fakeWorkCounter is a backend stub whose guest-work count the test controls, so
// CPU accounting can be checked without executing real guest code.
type fakeWorkCounter struct {
	*testBackend
	work    uint64
	unit    string
	failing bool
}

func (f *fakeWorkCounter) GuestWork() (uint64, error) {
	if f.failing {
		return 0, errNoWork
	}
	return f.work, nil
}

func (f *fakeWorkCounter) Unit() string {
	if f.unit == "" {
		return "instructions"
	}
	return f.unit
}

// testCPUContext builds a Context whose backend reports `work` units and whose
// current thread is `tid`.
func testCPUContext(work uint64, tid int) (*Context, *fakeWorkCounter) {
	b := &fakeWorkCounter{testBackend: newTestBackend(), work: work}
	c := &Context{B: b, Mem: memory.NewSpace(), CurrentTID: func() int { return tid }}
	return c, b
}

// mapScratch maps the buffer the time syscalls write into. It is mapped once per
// context because a second Map of the same range is a conflict.
func mapScratch(t *testing.T, c *Context) {
	t.Helper()
	if _, ok := c.Mem.Find(0x50000000); ok {
		return
	}
	if err := c.Mem.Map(0x50000000, 0x1000, 3, "test"); err != nil {
		t.Fatal(err)
	}
	if err := c.B.MemMap(0x50000000, 0x1000, 3); err != nil {
		t.Fatal(err)
	}
}

func readClock(t *testing.T, c *Context, clockid int32) (int64, int64) {
	t.Helper()
	mapScratch(t, c)
	if err := c.B.MemWrite(0x50000000, make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	if ret := sysClockGettime(c, [6]uint64{uint64(clockid), 0x50000000}); ret != 0 {
		t.Fatalf("clock_gettime(%d) = %d", clockid, ret)
	}
	got, err := c.B.MemRead(0x50000000, 16)
	if err != nil {
		t.Fatal(err)
	}
	return int64(binary.LittleEndian.Uint64(got[0:])), int64(binary.LittleEndian.Uint64(got[8:]))
}

// CPU time must advance with measured guest work, and the rate must be the
// documented virtual-core rate rather than anything derived from the host.
func TestProcessCPUTimeTracksGuestWork(t *testing.T) {
	c, b := testCPUContext(0, 42)
	mapScratch(t, c)
	// First read establishes the baseline; nothing has been charged yet.
	sec, nsec := readClock(t, c, 2)
	if sec != 0 || nsec != 0 {
		t.Fatalf("baseline CPU time = %d.%09d, want 0", sec, nsec)
	}
	// The guest executes 250ms worth of work at the virtual 1GHz rate.
	b.work = uint64(250 * time.Millisecond)
	sec, nsec = readClock(t, c, 2)
	if got := time.Duration(sec)*time.Second + time.Duration(nsec); got != 250*time.Millisecond {
		t.Fatalf("CLOCK_PROCESS_CPUTIME_ID = %v, want 250ms", got)
	}
	// More work accumulates rather than resetting.
	b.work += uint64(100 * time.Millisecond)
	sec, nsec = readClock(t, c, 2)
	if got := time.Duration(sec)*time.Second + time.Duration(nsec); got != 350*time.Millisecond {
		t.Fatalf("CLOCK_PROCESS_CPUTIME_ID = %v, want 350ms", got)
	}
}

// A backend that cannot measure guest work must leave the CPU clocks at zero
// rather than reporting a plausible-looking substitute.
func TestCPUTimeZeroWithoutMeasurement(t *testing.T) {
	c := &Context{B: newTestBackend(), Mem: memory.NewSpace(), CurrentTID: func() int { return 42 }}
	mapScratch(t, c)
	for _, id := range []int32{2, 3} {
		if sec, nsec := readClock(t, c, id); sec != 0 || nsec != 0 {
			t.Fatalf("clock %d without measurement = %d.%09d, want 0", id, sec, nsec)
		}
	}
	if _, ok := c.guestCPUTime(42, true); ok {
		t.Fatal("guestCPUTime claimed measurement without a WorkCounter backend")
	}
}

// A backend whose counter fails must not have a partial or stale value used.
func TestCPUTimeZeroWhenCounterFails(t *testing.T) {
	c, b := testCPUContext(0, 42)
	mapScratch(t, c)
	readClock(t, c, 2) // baseline at work=0
	b.work = uint64(time.Second)
	readClock(t, c, 2) // charge 1s
	b.failing = true
	// A failing read leaves the clock on its last trusted measurement rather
	// than advancing or inventing one.
	sec, nsec := readClock(t, c, 2)
	if got := time.Duration(sec)*time.Second + time.Duration(nsec); got != time.Second {
		t.Fatalf("CPU time after failing counter = %v, want the last trusted 1s", got)
	}
}

// Thread CPU time must report only the calling thread's work. This is what the
// scheduler's switch-time accounting exists for: work done by another thread
// must not be billed to whoever calls clock_gettime.
func TestThreadCPUTimeIsPerThread(t *testing.T) {
	c, b := testCPUContext(0, 100) // tid 100 is running
	mapScratch(t, c)
	// Establish the baseline and record that tid 100 is the running thread. The
	// kernel is told this at every switch, so it never has to guess from whoever
	// happens to read a clock.
	c.SyncGuestWork(100, 100)
	readClock(t, c, 3)

	// tid 100 performs 40ms.
	b.work += uint64(40 * time.Millisecond)
	sec, nsec := readClock(t, c, 3)
	if got := time.Duration(sec)*time.Second + time.Duration(nsec); got != 40*time.Millisecond {
		t.Fatalf("tid 100 CPU time = %v, want 40ms", got)
	}

	// The scheduler switches to tid 200, which performs 60ms.
	c.SyncGuestWork(100, 200)
	b.work += uint64(60 * time.Millisecond)
	// tid 200 reports only its own 60ms...
	c.CurrentTID = func() int { return 200 }
	sec, nsec = readClock(t, c, 3)
	if got := time.Duration(sec)*time.Second + time.Duration(nsec); got != 60*time.Millisecond {
		t.Fatalf("tid 200 CPU time = %v, want 60ms (it must not be billed for tid 100's work)", got)
	}
	// ...while the process total is the sum.
	sec, nsec = readClock(t, c, 2)
	if got := time.Duration(sec)*time.Second + time.Duration(nsec); got != 100*time.Millisecond {
		t.Fatalf("process CPU time = %v, want 100ms", got)
	}
	// Switching back to tid 100 preserves its earlier total.
	c.SyncGuestWork(200, 100)
	c.CurrentTID = func() int { return 100 }
	b.work += uint64(5 * time.Millisecond)
	sec, nsec = readClock(t, c, 3)
	if got := time.Duration(sec)*time.Second + time.Duration(nsec); got != 45*time.Millisecond {
		t.Fatalf("tid 100 CPU time after resume = %v, want 45ms", got)
	}
}

// getrusage must carry the same measured CPU time in ru_utime, and leave the
// fields nothing measures at zero.
func TestGetrusageReportsMeasuredCPUTime(t *testing.T) {
	c, b := testCPUContext(0, 42)
	mapScratch(t, c)
	b.work = uint64(1500 * time.Millisecond)
	if ret := sysGetrusage(c, [6]uint64{0, 0x50000000}); ret != 0 {
		t.Fatalf("getrusage = %d", ret)
	}
	got, err := c.B.MemRead(0x50000000, 144)
	if err != nil {
		t.Fatal(err)
	}
	sec := int64(binary.LittleEndian.Uint64(got[0:]))
	usec := int64(binary.LittleEndian.Uint64(got[8:]))
	if sec != 1 || usec != 500000 {
		t.Fatalf("ru_utime = %d.%06d, want 1.500000", sec, usec)
	}
	// ru_stime is not separately measured, so it stays zero rather than being
	// duplicated from ru_utime.
	if st := int64(binary.LittleEndian.Uint64(got[16:])); st != 0 {
		t.Fatalf("ru_stime = %d, want 0", st)
	}
	// ru_maxrss and the rest are unmeasured here.
	for _, off := range []int{32, 40, 48, 56, 64} {
		if v := binary.LittleEndian.Uint64(got[off:]); v != 0 {
			t.Fatalf("unmeasured rusage field at %d = %d, want 0", off, v)
		}
	}
}

// RUSAGE_CHILDREN must not restate the parent's total as though it were a
// child's: no per-child accounting is measured, so it stays zero.
func TestGetrusageChildrenStaysZero(t *testing.T) {
	c, b := testCPUContext(0, 42)
	mapScratch(t, c)
	b.work = uint64(2 * time.Second)
	if ret := sysGetrusage(c, [6]uint64{^uint64(0), 0x50000000}); ret != 0 { // -1 = RUSAGE_CHILDREN
		t.Fatalf("getrusage(CHILDREN) = %d", ret)
	}
	got, err := c.B.MemRead(0x50000000, 144)
	if err != nil {
		t.Fatal(err)
	}
	for _, off := range []int{0, 8, 16, 24} {
		if v := binary.LittleEndian.Uint64(got[off:]); v != 0 {
			t.Fatalf("rusage(CHILDREN) CPU field at %d = %d, want 0", off, v)
		}
	}
}

// times() must report the measured CPU time in USER_HZ ticks, matching the
// process CPU clock rather than host elapsed time.
func TestTimesReportsMeasuredCPUTime(t *testing.T) {
	c, b := testCPUContext(0, 42)
	mapScratch(t, c)
	b.work = uint64(250 * time.Millisecond)
	if ret := sysTimes(c, [6]uint64{0x50000000}); ret < 0 {
		t.Fatalf("times = %d", ret)
	}
	got, err := c.B.MemRead(0x50000000, 32)
	if err != nil {
		t.Fatal(err)
	}
	// 250ms is 25 ticks at USER_HZ=100.
	if ticks := int64(binary.LittleEndian.Uint64(got[0:])); ticks != 25 {
		t.Fatalf("tms_utime = %d ticks, want 25", ticks)
	}
	if ticks := int64(binary.LittleEndian.Uint64(got[8:])); ticks != 0 {
		t.Fatalf("tms_stime = %d ticks, want 0 (no system-time measurement)", ticks)
	}
	// Child times are unmeasured.
	for _, off := range []int{16, 24} {
		if v := binary.LittleEndian.Uint64(got[off:]); v != 0 {
			t.Fatalf("times() child field at %d = %d, want 0", off, v)
		}
	}
}

// The reported CPU time must not depend on how long the host takes: the same
// measured work yields the same answer no matter how the accounting call is
// spaced in wall-clock time.
func TestCPUTimeIsIndependentOfHostElapsed(t *testing.T) {
	c, b := testCPUContext(0, 42)
	mapScratch(t, c)
	readClock(t, c, 2) // baseline
	b.work = uint64(10 * time.Millisecond)
	first := func() time.Duration { s, n := readClock(t, c, 2); return time.Duration(s)*time.Second + time.Duration(n) }()
	time.Sleep(20 * time.Millisecond) // real host time passes, no guest work
	second := func() time.Duration { s, n := readClock(t, c, 2); return time.Duration(s)*time.Second + time.Duration(n) }()
	if first != second {
		t.Fatalf("CPU time changed while the guest was idle: %v -> %v (host time is leaking in)", first, second)
	}
	if first != 10*time.Millisecond {
		t.Fatalf("CPU time = %v, want 10ms", first)
	}
}

// The measured unit must be reported, so a CPU time can always be traced back to
// what was actually counted.
func TestGuestCPUUnitReported(t *testing.T) {
	c, b := testCPUContext(0, 42)
	if got := c.GuestCPUUnit(); got != "instructions" {
		t.Fatalf("unit = %q, want %q", got, "instructions")
	}
	b.unit = "cycles"
	c.cpu.unit = ""
	if got := c.GuestCPUUnit(); got != "cycles" {
		t.Fatalf("unit = %q, want %q", got, "cycles")
	}
	// A backend without measurement reports no unit at all.
	plain := &Context{B: newTestBackend(), Mem: memory.NewSpace()}
	if got := plain.GuestCPUUnit(); got != "" {
		t.Fatalf("unit without WorkCounter = %q, want empty", got)
	}
}
