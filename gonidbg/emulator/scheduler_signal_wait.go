package emulator

import (
	"time"

	"github.com/sisi0318/gonidbg/internal/kernel"
)

// parkSignalWait shares the ppoll Stop/resume path. No guest execution occurs
// here: the outer scheduler retries only after backend Start has returned.
func (e *Emulator) parkSignalWait(d time.Duration, retry func() int64, interrupted func() bool) int64 {
	p := &pendingPoll{retry: func() int64 {
		// Inspect before consuming the wait target. EINTR leaves both the target
		// and the interrupting signal pending for subsequent wait/delivery.
		if interrupted != nil && interrupted() {
			return -kernel.EINTR
		}
		return retry()
	}, deadline: time.Now().Add(d)}
	if e.curFiber != nil {
		e.curFiber.poll = p
	} else {
		e.mainPoll = p
		e.mainYield = true
	}
	_ = e.be.Stop()
	return 0
}
