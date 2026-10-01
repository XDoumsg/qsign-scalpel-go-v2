package kernel

import (
	"fmt"
	"testing"
	"time"
)

func TestSignalWaitCapturesTIDMaskAndDequeuesOnce(t *testing.T) {
	c, b, _ := signalFixture(t)
	tid := 100
	c.CurrentTID = func() int { return tid }
	signalPut(t, b, 0x10000, 1<<11)
	signalPut(t, b, 0x10020, 1)
	signalPut(t, b, 0x10028, 0)
	var retry func() int64
	c.SignalWait = func(d time.Duration, r func() int64, _ func() bool) int64 {
		if d != time.Second {
			t.Fatal(d)
		}
		retry = r
		return 0
	}
	if got := sysSigtimedwait(c, [6]uint64{0x10000, 0x10100, 0x10020, 8}); got != 0 || retry == nil {
		t.Fatalf("ret=%d retry=%v", got, retry != nil)
	}
	// Another thread is current and the guest sigset has changed since parking.
	tid = 101
	signalPut(t, b, 0x10000, 1<<9)
	c.signalMasks.pending = map[int64][]uint64{100: {10}, 101: {12}}
	if got := retry(); got != -EAGAIN {
		t.Fatalf("consumed unrelated signal: %d", got)
	}
	c.signalMasks.pending[100] = append(c.signalMasks.pending[100], 12)
	if got := retry(); got != 12 {
		t.Fatalf("ret=%d", got)
	}
	if got := retry(); got != -EAGAIN {
		t.Fatalf("double dequeue: %d", got)
	}
	if q := c.signalMasks.pending[100]; len(q) != 1 || q[0] != 10 {
		t.Fatal(q)
	}
	if q := c.signalMasks.pending[101]; len(q) != 1 || q[0] != 12 {
		t.Fatal(q)
	}
	if got := signalGet(t, b, 0x10100); got != 12 {
		t.Fatalf("siginfo=%x", got)
	}
}

func TestSignalWaitPendingInspectionBoundaries(t *testing.T) {
	c, b, _ := signalFixture(t)
	tid := 100
	c.CurrentTID = func() int { return tid }
	signalPut(t, b, 0x10000, 1<<11)
	signalPut(t, b, 0x10020, 1)
	var retry func() int64
	var interrupted func() bool
	c.SignalWait = func(_ time.Duration, r func() int64, i func() bool) int64 {
		retry, interrupted = r, i
		return 0
	}
	if got := sysSigtimedwait(c, [6]uint64{0x10000, 0x10100, 0x10020, 8}); got != 0 {
		t.Fatal(got)
	}
	tid = 101
	signalPut(t, b, 0x10000, 1<<9)
	c.signalMasks.pending = map[int64][]uint64{101: {10}, 100: {12}}
	if interrupted() {
		t.Fatal("target or foreign TID interrupted")
	}
	c.signalMasks.pending[100] = []uint64{10, 12}
	c.signalMasks.byTID = map[int64]uint64{100: 1 << 9}
	if interrupted() {
		t.Fatal("blocked non-target interrupted")
	}
	c.signalMasks.byTID[100] = 0
	var ignored signalAction
	ignored.raw[0] = 1
	c.signalMasks.actions = map[uint64]signalAction{10: ignored}
	if interrupted() {
		t.Fatal("ignored signal interrupted")
	}
	delete(c.signalMasks.actions, 10)
	if !interrupted() {
		t.Fatal("non-target did not interrupt")
	}
	if len(c.signalMasks.pending[100]) != 2 || len(c.signalMasks.pending[101]) != 1 {
		t.Fatal("inspection consumed pending signal")
	}
	if _, ok := c.signalMasks.waiting[100]; ok {
		t.Fatal("EINTR retained wait registration")
	}
	if signalGet(t, b, 0x10100) != 0 {
		t.Fatal("inspection wrote siginfo")
	}
	if got := retry(); got != 12 {
		t.Fatalf("target lost after EINTR: %d", got)
	}
}

func TestSignalWaitDefaultAdmissionAndCleanup(t *testing.T) {
	for _, sig := range []uint64{10, 12, 17, 64} {
		t.Run(fmt.Sprint(sig), func(t *testing.T) {
			c, b, _ := signalFixture(t)
			send := func(s uint64) int64 { return sysTgkill(c, [6]uint64{100, 100, s}) }
			if sig == 17 {
				if got := send(sig); got != 0 {
					t.Fatal(got)
				}
				if c.Exited {
					t.Fatal("default execution fabricated")
				}
				signalPut(t, b, 0x10000, 1<<(sig-1))
				if got := sysSigtimedwait(c, [6]uint64{0x10000, 0, 0, 8}); got != int64(sig) {
					t.Fatal(got)
				}
			} else if got := send(sig); got != -ENOSYS {
				t.Fatal(got)
			}
			signalPut(t, b, 0x10000, 1<<(sig-1))
			signalPut(t, b, 0x10020, 1)
			var retry func() int64
			c.SignalWait = func(_ time.Duration, r func() int64, _ func() bool) int64 { retry = r; return 0 }
			if got := sysSigtimedwait(c, [6]uint64{0x10000, 0, 0x10020, 8}); got != 0 {
				t.Fatal(got)
			}
			for _, unsupported := range []uint64{9, 19, 15} {
				if got := send(unsupported); got != -ENOSYS {
					t.Fatalf("unmatched default %d: %d", unsupported, got)
				}
			}
			if got := send(sig); got != 0 {
				t.Fatal(got)
			}
			if c.Exited {
				t.Fatal("default execution fabricated")
			}
			if got := retry(); got != int64(sig) {
				t.Fatal(got)
			}
			if len(c.signalMasks.waiting) != 0 {
				t.Fatal("successful wait retained registration")
			}
			c.signalMasks.waiting[100] = signalWaitState{mask: 1 << 9, deadline: time.Now().Add(-time.Second)}
			if got := send(10); got != -ENOSYS {
				t.Fatalf("expired wait admitted default: %d", got)
			}
			if got := retry(); got != -EAGAIN {
				t.Fatal(got)
			}
			c.ForgetThreadState(100)
			if len(c.signalMasks.waiting) != 0 {
				t.Fatal("thread exit retained registration")
			}
		})
	}
}

func TestSignalWaitTimeoutValidationAndSaturation(t *testing.T) {
	c, b, _ := signalFixture(t)
	signalPut(t, b, 0x10000, 1<<11)
	called := false
	c.SignalWait = func(d time.Duration, _ func() int64, _ func() bool) int64 {
		called = true
		if d != time.Duration(1<<63-1) {
			t.Fatalf("overflowed duration %v", d)
		}
		return 123
	}
	signalPut(t, b, 0x10020, 1<<63-1)
	signalPut(t, b, 0x10028, 999999999)
	if got := sysSigtimedwait(c, [6]uint64{0x10000, 0, 0x10020, 8}); got != 123 || !called {
		t.Fatal(got)
	}
	called = false
	signalPut(t, b, 0x10028, 1000000000)
	if got := sysSigtimedwait(c, [6]uint64{0x10000, 0, 0x10020, 8}); got != -EINVAL || called {
		t.Fatal(got)
	}
	if got := sysSigtimedwait(c, [6]uint64{0x10000, 0, 0, 8}); got != -ENOSYS || called {
		t.Fatal(got)
	}
}
