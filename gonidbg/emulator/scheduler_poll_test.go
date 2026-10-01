package emulator

import (
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"testing"
	"time"
)

func TestPollFiniteFiberYieldsAndResumes(t *testing.T) {
	b := &futexTestBackend{regs: map[emu.Reg]uint64{}}
	waiter := &fiber{id: 1, tid: 11, state: fsRunnable}
	producer := &fiber{id: 2, tid: 12, state: fsRunnable}
	e := &Emulator{be: b, fibers: []*fiber{waiter, producer}, kctx: &kernel.Context{}}
	starts := 0
	produced := false
	b.start = func() {
		b.regs[emu.RegPC] = 0x1234
		if e.curFiber == producer {
			produced = true
			b.regs[emu.RegPC] = sentinel
			return
		}
		starts++
		if starts == 1 {
			if ret := e.parkPoll(time.Millisecond); ret != 0 {
				t.Fatal(ret)
			}
			return
		}
		if !produced {
			t.Fatal("poll resumed before producer")
		}
		if b.regs[emu.RegX0] != 0 {
			t.Fatal("timeout return not restored")
		}
		b.regs[emu.RegPC] = sentinel
	}
	if _, err := e.RunThreads(); err != nil {
		t.Fatal(err)
	}
	if starts != 2 || !produced || waiter.poll != nil || waiter.state != fsDone {
		t.Fatalf("starts%d produced%v state%d", starts, produced, waiter.state)
	}
}
func TestPollMainEarlierDeadlineAndErrorCleanup(t *testing.T) {
	b := &futexTestBackend{regs: map[emu.Reg]uint64{}}
	e := &Emulator{be: b, kctx: &kernel.Context{}}
	e.mainPoll = &pendingPoll{deadline: time.Now().Add(time.Millisecond)}
	worker := &fiber{state: fsWaiting, poll: &pendingPoll{deadline: time.Now().Add(time.Hour)}}
	e.fibers = []*fiber{worker}
	start := time.Now()
	if err := e.driveMainPoll(); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("overslept main deadline")
	}
	if e.mainPoll != nil || worker.state != fsWaiting {
		t.Fatal("pending state")
	}
	e.kctx.Exited = true
	e.mainPoll = &pendingPoll{deadline: time.Now().Add(time.Hour)}
	if err := e.driveMainPoll(); err == nil || e.mainPoll != nil {
		t.Fatal("error leaked main poll")
	}
	if ret := e.parkPoll(-1); ret != -kernel.ENOSYS {
		t.Fatal(ret)
	}
}
