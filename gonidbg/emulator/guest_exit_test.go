package emulator

import "testing"

func TestGuestExitedNilContext(t *testing.T) {
	var e *Emulator
	if exited, code := e.GuestExited(); exited || code != 0 {
		t.Fatalf("nil emulator: exited=%v code=%d", exited, code)
	}
	e = &Emulator{}
	if exited, code := e.GuestExited(); exited || code != 0 {
		t.Fatalf("nil kernel context: exited=%v code=%d", exited, code)
	}
}
