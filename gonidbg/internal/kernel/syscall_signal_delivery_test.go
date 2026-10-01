package kernel

import (
	"encoding/binary"
	"testing"
)

func TestSignalActionRoundTripAndFaultCommit(t *testing.T) {
	c, b, _ := signalFixture(t)
	call := table[SYS_rt_sigaction]
	signalPut(t, b, 0x10000, 0x12345678)
	signalPut(t, b, 0x10008, 0x04000000)
	signalPut(t, b, 0x10010, 0xabcdef)
	signalPut(t, b, 0x10018, ^uint64(0))
	if ret := call(c, [6]uint64{10, 0x10000, 0x10000, 8}); ret != 0 {
		t.Fatal(ret)
	}
	if got := signalGet(t, b, 0x10000); got != 0 {
		t.Fatalf("initial action = %x", got)
	}
	if ret := call(c, [6]uint64{10, 0, 0x10040, 8}); ret != 0 {
		t.Fatal(ret)
	}
	for i, want := range []uint64{0x12345678, 0x04000000, 0xabcdef, ^uint64(0) &^ (1 << 8) &^ (1 << 18)} {
		if got := signalGet(t, b, 0x10040+uint64(i*8)); got != want {
			t.Fatalf("word %d: %x != %x", i, got, want)
		}
	}
	signalPut(t, b, 0x10000, 0x87654321)
	if ret := call(c, [6]uint64{10, 0x10000, 0x20000, 8}); ret != -EFAULT {
		t.Fatal(ret)
	}
	action := c.signalMasks.actions[10]
	if got := binary.LittleEndian.Uint64(action.raw[:]); got != 0x87654321 {
		t.Fatal(got)
	}
}

func TestSignalActionValidation(t *testing.T) {
	c, _, _ := signalFixture(t)
	for _, a := range [][6]uint64{{0, 0, 0, 8}, {65, 0, 0, 8}, {10, 0, 0, 128}, {9, 0x10000, 0, 8}, {19, 0x10000, 0, 8}} {
		if ret := table[SYS_rt_sigaction](c, a); ret != -EINVAL {
			t.Fatalf("%v: %d", a, ret)
		}
	}
	for _, a := range [][6]uint64{{10, 0x10ff0, 0, 8}, {10, 0, 0x10ff0, 8}} {
		if ret := table[SYS_rt_sigaction](c, a); ret != -EFAULT {
			t.Fatal(ret)
		}
	}
	if ret := table[SYS_rt_sigaction](c, [6]uint64{9, 0, 0x10000, 8}); ret != 0 {
		t.Fatal(ret)
	}
}

func TestSignalTgkillLiveTargetAndPendingWait(t *testing.T) {
	c, b, _ := signalFixture(t)
	tid := 100
	live := true
	c.CurrentTID = func() int { return tid }
	c.ThreadExists = func(id int) bool { return id == 100 || (id == 101 && live) }
	send := table[SYS_tgkill]
	for _, tc := range []struct {
		a    [6]uint64
		want int64
	}{
		{[6]uint64{100, 101, 0}, 0}, {[6]uint64{100, 102, 0}, -3},
		{[6]uint64{999, 101, 0}, -3}, {[6]uint64{0, 101, 0}, -EINVAL},
		{[6]uint64{100, 101, 65}, -EINVAL}, {[6]uint64{100, 101, 10}, -ENOSYS},
	} {
		if ret := send(c, tc.a); ret != tc.want {
			t.Fatalf("%v: %d", tc.a, ret)
		}
	}
	tid = 101
	signalPut(t, b, 0x10000, (1<<9)|(1<<34))
	if ret := table[SYS_rt_sigprocmask](c, [6]uint64{sigSetmask, 0x10000, 0, 8}); ret != 0 {
		t.Fatal(ret)
	}
	tid = 100
	for _, sig := range []uint64{35, 10, 10, 35} {
		if ret := send(c, [6]uint64{100, 101, sig}); ret != 0 {
			t.Fatal(ret)
		}
	}
	wait := table[SYS_rt_sigtimedwait]
	if ret := wait(c, [6]uint64{0x10000, 0, 0x10080, 8}); ret != -EAGAIN {
		t.Fatalf("other thread consumed: %d", ret)
	}
	tid = 101
	for _, want := range []int64{10, 35, 35, -EAGAIN} {
		if ret := wait(c, [6]uint64{0x10000, 0x10100, 0x10080, 8}); ret != want {
			t.Fatalf("wait %d want %d", ret, want)
		}
	}
	info, _ := b.MemRead(0x10100, 128)
	if binary.LittleEndian.Uint32(info) != 35 || int32(binary.LittleEndian.Uint32(info[8:])) != -6 || binary.LittleEndian.Uint32(info[16:]) != 100 {
		t.Fatalf("siginfo: %x", info)
	}
	if ret := wait(c, [6]uint64{0x10000, 0, 0, 8}); ret != -ENOSYS {
		t.Fatal(ret)
	}
	live = false
	if ret := send(c, [6]uint64{100, 101, 0}); ret != -3 {
		t.Fatal(ret)
	}
}

func TestSignalPendingCopyFaultCleanupAndIgnore(t *testing.T) {
	c, b, _ := signalFixture(t)
	c.signalMasks.byTID = map[int64]uint64{100: 1 << 9}
	signalPut(t, b, 0x10000, 1<<9)
	send := func() {
		t.Helper()
		if ret := sysTgkill(c, [6]uint64{100, 100, 10}); ret != 0 {
			t.Fatal(ret)
		}
	}
	send()
	if ret := sysSigtimedwait(c, [6]uint64{0x10000, 0x20000, 0, 8}); ret != -EFAULT {
		t.Fatal(ret)
	}
	if len(c.signalMasks.pending[100]) != 0 {
		t.Fatal("fault did not dequeue")
	}
	send()
	c.ForgetThreadState(100)
	if len(c.signalMasks.pending[100]) != 0 {
		t.Fatal("exit retained pending")
	}
	signalPut(t, b, 0x10040, 1)
	if ret := table[SYS_rt_sigaction](c, [6]uint64{10, 0x10040, 0, 8}); ret != 0 {
		t.Fatal(ret)
	}
	send()
	if len(c.signalMasks.pending[100]) != 0 {
		t.Fatal("ignored signal queued")
	}
}

func TestSignalPrctlRegistrationAndUnsupportedBoundaries(t *testing.T) {
	c, b, _ := signalFixture(t)
	for _, nr := range []uint64{SYS_prctl, SYS_rt_sigaction, SYS_rt_sigprocmask, SYS_kill, SYS_tgkill, SYS_rt_sigtimedwait} {
		if table[nr] == nil || Names[nr] == "" {
			t.Fatalf("missing registration %d", nr)
		}
	}
	if table[SYS_mremap] == nil || Names[SYS_mremap] != "mremap" {
		t.Fatal("mremap registration missing")
	}
	writeCString(t, b, 0x10000, "signal-worker")
	if ret := table[SYS_prctl](c, [6]uint64{prSetName, 0x10000}); ret != 0 {
		t.Fatal(ret)
	}
	if ret := table[SYS_prctl](c, [6]uint64{prGetName, 0x10040}); ret != 0 {
		t.Fatal(ret)
	}
	name, _ := b.MemRead(0x10040, 16)
	if string(name[:13]) != "signal-worker" || name[13] != 0 {
		t.Fatalf("name=%q", name)
	}
	if ret := table[SYS_prctl](c, [6]uint64{0xdeadbeef}); ret != -EINVAL {
		t.Fatal(ret)
	}
	for _, tc := range []struct {
		a    [6]uint64
		want int64
	}{
		{[6]uint64{100, 0}, 0}, {[6]uint64{101, 0}, -3}, {[6]uint64{100, 10}, -ENOSYS}, {[6]uint64{0, 0}, -ENOSYS}, {[6]uint64{100, 65}, -EINVAL},
	} {
		if ret := table[SYS_kill](c, tc.a); ret != tc.want {
			t.Fatal(ret)
		}
	}
}
