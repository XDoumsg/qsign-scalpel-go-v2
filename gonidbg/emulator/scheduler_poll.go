package emulator

import (
	"fmt"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"time"
)

type pendingPoll struct {
	retry    func() int64 // pipe read: zero deadline, readiness consumes bytes once
	args     [6]uint64
	deadline time.Time
	result   int64
	done     bool
}

// Called inside the SVC hook: stop only, never recursively start the CPU.
func (e *Emulator) parkPoll(d time.Duration) int64 {
	if d < 0 {
		return -kernel.ENOSYS
	} // indefinite transport/signal waits not yet modeled
	p := &pendingPoll{args: syscallArgs(e.be), deadline: time.Now().Add(d)}
	if e.curFiber != nil {
		e.curFiber.poll = p
	} else {
		e.mainPoll = p
		e.mainYield = true
	}
	_ = e.be.Stop()
	return 0 // provisional, replaced before this task resumes
}

func (e *Emulator) checkPoll(p *pendingPoll) bool {
	if p.done {
		return true
	}
	if p.retry != nil {
		p.result = p.retry()
		p.done = p.result != -kernel.EAGAIN || (!p.deadline.IsZero() && !time.Now().Before(p.deadline))
		return p.done
	}
	p.result = e.kctx.PollReady(p.args)
	p.done = p.result != 0 || !time.Now().Before(p.deadline)
	return p.done
}

func (e *Emulator) wakePollFibers() {
	for _, f := range e.fibers {
		if f.poll != nil && f.state == fsWaiting && e.checkPoll(f.poll) {
			f.state = fsRunnable
		}
	}
}

// When no worker can run, sleep to the nearest poll deadline, then wake it.
func (e *Emulator) waitPollDeadline() bool {
	var next time.Time
	if e.mainPoll != nil {
		next = e.mainPoll.deadline
	}
	for _, f := range e.fibers {
		if f.poll != nil && !f.poll.deadline.IsZero() && f.state == fsWaiting && (next.IsZero() || f.poll.deadline.Before(next)) {
			next = f.poll.deadline
		}
	}
	if next.IsZero() {
		return false
	}
	if d := time.Until(next); d > 0 {
		time.Sleep(d)
	}
	e.wakePollFibers()
	return e.anyRunnable()
}

func (e *Emulator) driveMainPoll() error {
	p := e.mainPoll
	defer func() { e.mainPoll = nil }()
	for !e.checkPoll(p) {
		ran, err := e.RunThreads()
		if err != nil {
			return err
		}
		if e.checkPoll(p) {
			break
		}
		if ran == 0 {
			if p.retry != nil && p.deadline.IsZero() {
				return fmt.Errorf("scheduler: blocking pipe read has no runnable producer")
			}
			if d := time.Until(p.deadline); d > 0 {
				time.Sleep(d)
			}
		}
	}
	e.mainPoll = nil
	return e.be.RegWrite(emu.RegX0, uint64(p.result))
}

// parkPipeRead only stops the backend. Retry and producer execution happen in
// the same outer scheduler loop as ppoll, after Start has returned.
func (e *Emulator) parkPipeRead(retry func() int64) int64 {
	p := &pendingPoll{retry: retry}
	if e.curFiber != nil {
		e.curFiber.poll = p
	} else {
		e.mainPoll = p
		e.mainYield = true
	}
	_ = e.be.Stop()
	return 0
}
