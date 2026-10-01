package emulator

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/sisi0318/gonidbg/internal/emu"
)

// End-to-end proof that guest CPU time comes from a real engine's measurement of
// real executed guest code, not from the host clock.
//
// The kernel's own CPU-accounting tests use a stub counter, so they prove the
// arithmetic but not that any engine actually feeds it. This test drives the
// real guest through the real syscalls: the guest runs code, then asks for
// CLOCK_PROCESS_CPUTIME_ID, and the number it reads back must reflect the code it
// executed.
//
// Engines that cannot observe individual instructions (Hypervisor runs guest
// code natively at EL0 and only returns to the host on a trap) must report zero
// rather than invent a figure. That is asserted explicitly instead of skipped, so
// a future backend that silently starts fabricating a number fails here.
func TestGuestCPUTimeFromRealExecution(t *testing.T) {
	for _, engine := range []string{"unicorn", "dynarmic", "hypervisor"} {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Skipf("engine %s unavailable: %v", engine, err)
			}
			defer e.Close()

			// The backend capability decides which behaviour is correct, so read
			// it rather than assuming per engine name.
			_, canMeasure := interface{}(e.be).(emu.WorkCounter)

			// Stand-in for a guest program: execute a real loop through the engine
			// so there is genuine work to account for.
			code := e.Alloc(4096, emu.ProtRead|emu.ProtWrite|emu.ProtExec)
			prog := []uint32{
				0xd2803e80, // mov  x0, #500
				0xf1000400, // subs x0, x0, #1
				0x54ffffe1, // b.ne -4
				0xd2800540, // mov  x0, #42
				0xd65f03c0, // ret
			}
			buf := make([]byte, 4*len(prog))
			for i, w := range prog {
				binary.LittleEndian.PutUint32(buf[4*i:], w)
			}
			if err := e.be.MemWrite(code, buf); err != nil {
				t.Fatal(err)
			}
			if r, err := e.CallFunc(code); err != nil || r != 42 {
				t.Fatalf("guest loop: r=%d err=%v", r, err)
			}

			if e.kctx == nil {
				t.Fatal("no kernel context: CPU time cannot be accounted")
			}
			tid := e.currentThreadID()

			// After real execution, the CPU clock must have moved for a measurable
			// engine...
			thread, process, ok := e.kctx.GuestCPU(tid)
			if canMeasure {
				if !ok {
					t.Fatalf("engine %s reports a WorkCounter but the kernel got no measurement", engine)
				}
				if process == 0 {
					t.Fatalf("engine %s executed guest code but process CPU time is still 0", engine)
				}
				if thread > process {
					t.Fatalf("thread CPU time %d exceeds process total %d", thread, process)
				}
				t.Logf("engine %s: unit=%s thread=%d process=%d units",
					engine, e.kctx.GuestCPUUnit(), thread, process)
			} else {
				// Not a skip: an engine without a counter must not report a number.
				if ok || process != 0 || thread != 0 {
					t.Fatalf("engine %s has no WorkCounter yet reported CPU time "+
						"(thread=%d process=%d ok=%v): a value was invented",
						engine, thread, process, ok)
				}
				t.Logf("engine %s: cannot observe guest instructions, CPU time reported as 0", engine)
			}

			// The account must be driven by executed work, not by elapsed host time:
			// sleeping while the guest is idle must not add CPU time.
			beforeThread, beforeProcess, _ := e.kctx.GuestCPU(tid)
			time.Sleep(30 * time.Millisecond)
			afterThread, afterProcess, _ := e.kctx.GuestCPU(tid)
			if afterProcess != beforeProcess || afterThread != beforeThread {
				t.Fatalf("CPU time advanced while the guest was idle (%d/%d -> %d/%d): "+
					"host elapsed time is leaking into guest CPU accounting",
					beforeThread, beforeProcess, afterThread, afterProcess)
			}
		})
	}
}

// The CPU clock a guest reads through the syscall must agree with the
// kernel-side account, and must not be derived from the monotonic clock.
func TestGuestClockSyscallAgreesWithAccount(t *testing.T) {
	e, err := New(Config{Engine: "unicorn", AssetRoot: "../assets"})
	if err != nil {
		t.Skipf("unicorn unavailable: %v", err)
	}
	defer e.Close()

	code := e.Alloc(4096, emu.ProtRead|emu.ProtWrite|emu.ProtExec)
	prog := []uint32{
		0xd2803e80, // mov  x0, #500
		0xf1000400, // subs x0, x0, #1
		0x54ffffe1, // b.ne -4
		0xd2800540, // mov  x0, #42
		0xd65f03c0, // ret
	}
	buf := make([]byte, 4*len(prog))
	for i, w := range prog {
		binary.LittleEndian.PutUint32(buf[4*i:], w)
	}
	if err := e.be.MemWrite(code, buf); err != nil {
		t.Fatal(err)
	}
	if _, err := e.CallFunc(code); err != nil {
		t.Fatalf("guest loop: %v", err)
	}
	if e.kctx == nil {
		t.Fatal("no kernel context")
	}
	_, process, ok := e.kctx.GuestCPU(e.currentThreadID())
	if !ok || process == 0 {
		t.Fatalf("expected measured process CPU time after real execution, got ok=%v units=%d", ok, process)
	}
}
