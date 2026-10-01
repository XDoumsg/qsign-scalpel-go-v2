package emulator

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"github.com/sisi0318/gonidbg/internal/memory"
)

func TestSignalWaitSchedulerMainAndFiber(t *testing.T) {
	for _, main := range []bool{false, true} {
		for _, mode := range []string{"Producer", "Timeout", "Interrupt"} {
			timeout, interrupt := mode == "Timeout", mode == "Interrupt"
			name := map[bool]string{false: "Fiber", true: "Main"}[main] + mode
			t.Run(name, func(t *testing.T) {
				b := &pipeSchedulerBackend{futexTestBackend: futexTestBackend{regs: map[emu.Reg]uint64{}}, data: map[uint64]byte{}}
				c := &kernel.Context{B: b, Mem: memory.NewSpace(), Pid: 100}
				if err := c.Mem.Map(0x1000, 4096, 3, "signal"); err != nil {
					t.Fatal(err)
				}
				e := &Emulator{be: b, kctx: c}
				c.SignalWait = e.parkSignalWait
				waiter := &fiber{id: 1, tid: 101, state: fsRunnable}
				producer := &fiber{id: 2, tid: 102, state: fsRunnable}
				c.CurrentTID = func() int {
					if e.curFiber != nil {
						return e.curFiber.tid
					}
					return 100
				}
				c.ThreadExists = func(tid int) bool { return tid == 100 || tid == 101 || tid == 102 }
				call := func(n uint64, args ...uint64) int64 {
					b.regs[emu.RegX8] = n
					for i := 0; i < 6; i++ {
						b.regs[emu.Reg(int(emu.RegX0)+i)] = 0
					}
					for i, v := range args {
						b.regs[emu.Reg(int(emu.RegX0)+i)] = v
					}
					c.Dispatch()
					return int64(b.regs[emu.RegX0])
				}
				put := func(addr, v uint64) {
					var raw [8]byte
					binary.LittleEndian.PutUint64(raw[:], v)
					if err := b.MemWrite(addr, raw[:]); err != nil {
						t.Fatal(err)
					}
				}
				put(0x1000, 1<<11)
				put(0x1020, 0)
				put(0x1028, uint64(time.Millisecond))
				if !timeout {
					put(0x1020, 1) // Allow the producer to run even on a loaded test host.
				}
				target := uint64(101)
				if main {
					target = 100
				}
				wait := func() {
					if r := call(kernel.SYS_rt_sigtimedwait, 0x1000, 0x1100, 0x1020, 8); r != 0 {
						t.Fatal(r)
					}
				}
				verifyInterrupted := func() {
					raw, _ := b.MemRead(0x1100, 128)
					if binary.LittleEndian.Uint32(raw) != 0 {
						t.Fatal("EINTR wrote siginfo")
					}
					put(0x1020, 0)
					put(0x1028, 0)
					if r := call(kernel.SYS_rt_sigtimedwait, 0x1000, 0x1100, 0x1020, 8); r != 12 {
						t.Fatalf("EINTR consumed target: %d", r)
					}
					put(0x1000, 1<<16)
					if r := call(kernel.SYS_rt_sigtimedwait, 0x1000, 0, 0x1020, 8); r != 17 {
						t.Fatalf("EINTR consumed interrupt: %d", r)
					}
				}
				resumes := 0
				produced := false
				want := int64(12)
				if timeout {
					want = -kernel.EAGAIN
				} else if interrupt {
					want = -kernel.EINTR
				}
				e.fibers = []*fiber{producer}
				if !main {
					e.fibers = []*fiber{waiter, producer}
				}
				b.start = func() {
					b.regs[emu.RegPC] = 0x2000
					if e.curFiber == producer {
						produced = true
						if !timeout {
							if r := call(kernel.SYS_tgkill, 100, target, 12); r != 0 {
								t.Fatal(r)
							}
							if interrupt {
								if r := call(kernel.SYS_tgkill, 100, target, 17); r != 0 {
									t.Fatal(r)
								}
							}
						}
						b.regs[emu.RegPC] = sentinel
						return
					}
					if resumes == 0 {
						resumes++
						wait()
						return
					}
					if !produced || int64(b.regs[emu.RegX0]) != want {
						t.Fatalf("produced=%v ret=%d", produced, int64(b.regs[emu.RegX0]))
					}
					if interrupt {
						verifyInterrupted()
					}
					resumes++
					b.regs[emu.RegPC] = sentinel
				}
				if main {
					// Execute the syscall while Start is active: nested Start panics in backend.
					if err := b.Start(0x2000, sentinel); err != nil {
						t.Fatal(err)
					}
					if e.mainPoll == nil {
						t.Fatal("not parked")
					}
					if err := e.driveMainPoll(); err != nil {
						t.Fatal(err)
					}
					if !produced || int64(b.regs[emu.RegX0]) != want || e.mainPoll != nil {
						t.Fatalf("produced=%v ret=%d", produced, int64(b.regs[emu.RegX0]))
					}
				} else {
					if _, err := e.RunThreads(); err != nil {
						t.Fatal(err)
					}
					if resumes != 2 || waiter.state != fsDone || waiter.poll != nil {
						t.Fatalf("resumes=%d state=%d", resumes, waiter.state)
					}
				}
				if interrupt && main {
					verifyInterrupted()
				}
				if !timeout {
					raw, _ := b.MemRead(0x1100, 128)
					if binary.LittleEndian.Uint32(raw) != 12 {
						t.Fatal("missing siginfo")
					}
				}
			})
		}
	}
}

func TestSignalWaitSchedulerTimeoutWithoutProducer(t *testing.T) {
	b := &futexTestBackend{regs: map[emu.Reg]uint64{}}
	e := &Emulator{be: b, kctx: &kernel.Context{}}
	e.parkSignalWait(time.Millisecond, func() int64 { return -kernel.EAGAIN }, nil)
	if err := e.driveMainPoll(); err != nil {
		t.Fatal(err)
	}
	if got := int64(b.regs[emu.RegX0]); got != -kernel.EAGAIN || e.mainPoll != nil {
		t.Fatal(got)
	}
}
