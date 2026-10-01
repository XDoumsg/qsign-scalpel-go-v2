package emulator

import "testing"

func TestGuestThreadExists(t *testing.T) {
	e := &Emulator{cfg: Config{Pid: 100}}
	for _, state := range []fiberState{fsRunnable, fsWaiting, fsSleeping, fsParked, fsDone} {
		f := &fiber{tid: 101, state: state}
		e.fibers = []*fiber{f}
		e.curFiber = f
		if !e.guestThreadExists(100) || e.guestThreadExists(101) != (state != fsDone) || e.guestThreadExists(102) || e.guestThreadExists(-1) {
			t.Fatalf("state %v", state)
		}
	}
}
