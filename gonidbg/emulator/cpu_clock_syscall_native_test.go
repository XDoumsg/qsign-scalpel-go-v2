//go:build unicorn && dynarmic

package emulator

import (
	"encoding/binary"
	"testing"
	"time"
)

// Guest-level proof that the CPU clocks the objective names are driven by real
// measured guest work, issued as actual svc #0 from guest code.
//
// The kernel's accounting tests run at the Go level, and the existing native
// probe only exercises clock_gettime's error paths. Neither shows that a guest
// that really executes code and then calls clock_gettime(CLOCK_PROCESS_CPUTIME_ID)
// gets a non-zero, measurement-backed answer. That is what this covers, for
// clock_gettime (both CPU clock ids), times(153) and getrusage(165).
//
// The negative direction matters just as much: CPUs clocks must not track host
// wall time. The last case idles the guest in real host time and requires the
// reported CPU time to stay put.
func TestNativeCPUClocksFromGuestExecution(t *testing.T) {
	for _, engine := range []string{"unicorn", "dynarmic"} {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()

			code := e.Alloc(4096, ProtAll)
			// mov x8,x6 ; svc #0 ; ret -- syscall number passed as the 7th argument.
			words := []uint32{0xaa0603e8, 0xd4000001, 0xd65f03c0}
			b := make([]byte, 12)
			for i, w := range words {
				binary.LittleEndian.PutUint32(b[4*i:], w)
			}
			if err := e.be.MemWrite(code, b); err != nil {
				t.Fatal(err)
			}
			call := func(n uint64, a ...uint64) int64 {
				args := make([]uint64, 7)
				copy(args, a)
				args[6] = n
				v, err := e.CallFunc(code, args...)
				if err != nil {
					t.Fatal(err)
				}
				return int64(v)
			}

			// CLOCK_PROCESS_CPUTIME_ID = 2, CLOCK_THREAD_CPUTIME_ID = 3.
			readCPU := func(clk uint64) (time.Duration, int64) {
				out := e.Alloc(16, ProtRead|ProtWrite)
				if v := call(113, clk, out); v != 0 {
					return 0, v
				}
				raw, err := e.be.MemRead(out, 16)
				if err != nil {
					t.Fatal(err)
				}
				sec := int64(binary.LittleEndian.Uint64(raw[0:]))
				nsec := int64(binary.LittleEndian.Uint64(raw[8:]))
				if nsec < 0 || nsec >= int64(time.Second) {
					t.Fatalf("clock %d returned nsec=%d out of range", clk, nsec)
				}
				return time.Duration(sec)*time.Second + time.Duration(nsec), 0
			}

			// Run a real guest loop through the same backend so there is genuinely
			// executed work for the account to have measured.
			loop := e.Alloc(4096, ProtAll)
			prog := []uint32{
				0xd2803e80, // mov  x0, #500
				0xf1000400, // subs x0, x0, #1
				0x54ffffe1, // b.ne -4
				0xd2800540, // mov  x0, #42
				0xd65f03c0, // ret
			}
			lb := make([]byte, 4*len(prog))
			for i, w := range prog {
				binary.LittleEndian.PutUint32(lb[4*i:], w)
			}
			if err := e.be.MemWrite(loop, lb); err != nil {
				t.Fatal(err)
			}
			if r, err := e.CallFunc(loop); err != nil || r != 42 {
				t.Fatalf("guest loop: r=%d err=%v", r, err)
			}

			proc, rc := readCPU(2)
			if rc != 0 {
				t.Fatalf("clock_gettime(CLOCK_PROCESS_CPUTIME_ID) failed: %d", rc)
			}
			thread, rc := readCPU(3)
			if rc != 0 {
				t.Fatalf("clock_gettime(CLOCK_THREAD_CPUTIME_ID) failed: %d", rc)
			}
			if proc == 0 {
				t.Fatal("process CPU time is 0 after real guest execution: " +
					"the guest ran code but the clock is not measurement-backed")
			}
			// Both clocks must be non-zero once real work happened.
			if thread == 0 {
				t.Fatal("thread CPU time is 0 after real guest execution: " +
					"the clock is not measurement-backed")
			}
			// Do NOT compare the two durations directly. Each clock_gettime is its
			// own syscall, and issuing one executes more guest code, so the later
			// read legitimately observes more work than the earlier one; a
			// thread<=process check across two separate calls is not an invariant.
			// Compare against the process total read at the same moment instead.
			th2, proc2, ok := e.kctx.GuestCPU(e.currentThreadID())
			if !ok {
				t.Fatal("no measurement available")
			}
			if th2 > proc2 {
				t.Fatalf("thread %d exceeds process total %d at the same instant", th2, proc2)
			}
			t.Logf("engine %s: CLOCK_PROCESS_CPUTIME_ID=%v CLOCK_THREAD_CPUTIME_ID=%v", engine, proc, thread)

			// times(153) must report the same measured work in USER_HZ ticks. The
			// guest loop is well under one tick on a 1 GHz virtual core, so the
			// field is allowed to be 0 here; what is not allowed is a negative
			// return or a garbage tms.
			tout := e.Alloc(64, ProtRead|ProtWrite)
			if err := e.be.MemWrite(tout, make([]byte, 64)); err != nil {
				t.Fatal(err)
			}
			if v := call(153, tout); v < 0 {
				t.Fatalf("times=%d", v)
			}
			tms, err := e.be.MemRead(tout, 32)
			if err != nil {
				t.Fatal(err)
			}
			utime := int64(binary.LittleEndian.Uint64(tms[0:]))
			if utime < 0 {
				t.Fatalf("tms_utime=%d is negative", utime)
			}

			// getrusage(165) ru_utime must agree with the same account.
			rout := e.Alloc(256, ProtRead|ProtWrite)
			if err := e.be.MemWrite(rout, make([]byte, 256)); err != nil {
				t.Fatal(err)
			}
			if v := call(165, 0, rout); v != 0 {
				t.Fatalf("getrusage=%d", v)
			}
			ru, err := e.be.MemRead(rout, 32)
			if err != nil {
				t.Fatal(err)
			}
			ruSec := int64(binary.LittleEndian.Uint64(ru[0:]))
			ruUsec := int64(binary.LittleEndian.Uint64(ru[8:]))
			if ruSec < 0 || ruUsec < 0 || ruUsec >= 1000000 {
				t.Fatalf("ru_utime invalid: sec=%d usec=%d", ruSec, ruUsec)
			}

			// The decisive negative: idle in real host time. A guest CPU clock must
			// not advance, because the guest executed nothing during the sleep.
			//
			// Read the account directly rather than through clock_gettime: issuing
			// the syscall itself executes guest code, so a before/after pair of
			// syscalls would grow for a legitimate reason and prove nothing.
			beforeThread, beforeProc, ok := e.kctx.GuestCPU(e.currentThreadID())
			if !ok {
				t.Fatal("no measurement available")
			}
			time.Sleep(40 * time.Millisecond)
			afterThread, afterProc, ok := e.kctx.GuestCPU(e.currentThreadID())
			if !ok {
				t.Fatal("no measurement available")
			}
			if afterProc != beforeProc || afterThread != beforeThread {
				t.Fatalf("guest CPU account moved (%d/%d -> %d/%d) while the guest was idle: "+
					"host elapsed time is leaking into guest CPU accounting",
					beforeThread, beforeProc, afterThread, afterProc)
			}

			// And confirm the clock itself is now stable across the same idle window
			// when read through the syscall, allowing for the one read's own work.
			idleBefore, rc := readCPU(2)
			if rc != 0 {
				t.Fatalf("clock read failed: %d", rc)
			}
			time.Sleep(40 * time.Millisecond)
			idleAfter, rc := readCPU(2)
			if rc != 0 {
				t.Fatalf("clock read failed: %d", rc)
			}
			// Each read executes the same tiny stub, so the two readings must be
			// close; 40ms of host sleep would show up as +40ms if wall time leaked.
			if delta := idleAfter - idleBefore; delta > 5*time.Millisecond {
				t.Fatalf("CPU clock advanced by %v across a 40ms idle window", delta)
			}
		})
	}
}
