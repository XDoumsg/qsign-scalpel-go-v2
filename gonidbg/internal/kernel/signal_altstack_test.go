package kernel

import (
	"encoding/binary"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
)

func putAltstack(t *testing.T, b *testBackend, base, size, flags uint64) {
	t.Helper()
	signalPut(t, b, 0x10080, base)
	signalPut(t, b, 0x10088, flags)
	signalPut(t, b, 0x10090, size)
}
func TestSignalAltstackQueryUpdateAndBoundaries(t *testing.T) {
	c, b, _ := signalFixture(t)
	call := table[SYS_sigaltstack]
	if got := call(c, [6]uint64{0, 0x10100}); got != 0 {
		t.Fatal(got)
	}
	if signalGet(t, b, 0x10108) != ssDisable {
		t.Fatal("initial stack not disabled")
	}
	putAltstack(t, b, 0x40000, 5120, 0)
	if got := call(c, [6]uint64{0x10080, 0x10080}); got != 0 {
		t.Fatal(got)
	}
	if signalGet(t, b, 0x10088) != ssDisable {
		t.Fatal("aliased old stack")
	}
	for _, sp := range []uint64{0x40000, 0x40001, 0x41400, 0x41401} {
		b.regs[emu.RegSP] = sp
		if got := call(c, [6]uint64{0, 0x10100}); got != 0 {
			t.Fatal(got)
		}
		want := uint64(0)
		if sp > 0x40000 && sp <= 0x41400 {
			want = ssOnstack
		}
		if got := signalGet(t, b, 0x10108); got != want {
			t.Fatalf("sp=%x flags=%d want=%d", sp, got, want)
		}
		putAltstack(t, b, 0, 0, ssDisable)
		if want == ssOnstack {
			if got := call(c, [6]uint64{0x10080}); got != -EPERM {
				t.Fatal(got)
			}
		}
	}
	b.regs[emu.RegSP] = 0
	for _, tc := range []struct {
		base, size, flags uint64
		want              int64
	}{
		{0x50000, 5119, 0, -ENOMEM}, {0x50000, 5120, 4, -EINVAL},
		{0x50000, 5120, 1 << 31, -EINVAL}, {^uint64(0) - 4095, 5120, 0, -EINVAL},
	} {
		putAltstack(t, b, tc.base, tc.size, tc.flags)
		if got := call(c, [6]uint64{0x10080}); got != tc.want {
			t.Fatalf("%+v got %d", tc, got)
		}
		if c.signalMasks.altstack[100].base != 0x40000 {
			t.Fatal("bad update committed")
		}
	}
	putAltstack(t, b, 0x50000, 5120, ssOnstack)
	if got := call(c, [6]uint64{0x10080, 0x10ff0}); got != -EFAULT {
		t.Fatal(got)
	}
	if c.signalMasks.altstack[100].base != 0x50000 {
		t.Fatal("copyout rolled back update")
	}
	for _, p := range []uint64{0x10ff0, 0x20000, ^uint64(0) - 10} {
		if got := call(c, [6]uint64{p}); got != -EFAULT {
			t.Fatal(got)
		}
	}
	putAltstack(t, b, ^uint64(0), 1, ssDisable)
	if got := call(c, [6]uint64{0x10080}); got != 0 {
		t.Fatal(got)
	}
	if c.signalMasks.altstack[100].size != 0 {
		t.Fatal("disable retained size")
	}
}

func TestSignalAltstackGuestPointerPermissions(t *testing.T) {
	c, b, _ := signalFixture(t)
	putAltstack(t, b, 0x40000, 5120, 0)
	if err := c.Mem.Protect(0x10000, 4096, emu.ProtWrite); err != nil {
		t.Fatal(err)
	}
	if got := sysSigaltstack(c, [6]uint64{0x10080}); got != -EFAULT {
		t.Fatal(got)
	}
	if len(c.signalMasks.altstack) != 0 {
		t.Fatal("unreadable input committed")
	}
	if err := c.Mem.Protect(0x10000, 4096, emu.ProtRead); err != nil {
		t.Fatal(err)
	}
	if got := sysSigaltstack(c, [6]uint64{0x10080, 0x10100}); got != -EFAULT {
		t.Fatal(got)
	}
	if c.signalMasks.altstack[100].base != 0x40000 {
		t.Fatal("copyout permission fault rolled back")
	}
}

func TestSignalAltstackDeliverySelectionAndReturn(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		flags, initialSP, wantSP uint64
		enabled                  bool
	}{
		{"onstack", saOnstack, 0x24000, (0x48003 - signalFrameSize) &^ 15, true},
		{"ordinary", 0, 0x24000, (0x24000 - signalFrameSize) &^ 15, true},
		{"disabled fallback", saOnstack, 0x24000, (0x24000 - signalFrameSize) &^ 15, false},
		{"already on alternate", saOnstack, 0x47800, (0x47800 - signalFrameSize) &^ 15, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, b := deliveryFixture(t)
			if err := c.Mem.Map(0x40000, 0x9000, 3, "altstack"); err != nil {
				t.Fatal(err)
			}
			if tc.enabled {
				putAltstack(t, b.testBackend, 0x40003, 0x8000, 0)
				if got := sysSigaltstack(c, [6]uint64{0x10080}); got != 0 {
					t.Fatal(got)
				}
			}
			signalPut(t, b.testBackend, 0x10008, tc.flags)
			if got := c.signalMasks.sigaction(c, [6]uint64{10, 0x10000, 0, 8}); got != 0 {
				t.Fatal(got)
			}
			b.regs[emu.RegSP] = tc.initialSP
			if got := sysTgkill(c, [6]uint64{100, 100, 10}); got != 0 {
				t.Fatal(got)
			}
			if got := c.DeliverPendingSignal(); got != 1 {
				t.Fatal(got)
			}
			if b.regs[emu.RegSP] != tc.wantSP {
				t.Fatalf("SP=%x want=%x", b.regs[emu.RegSP], tc.wantSP)
			}
			if got := sysSigaltstack(c, [6]uint64{0, 0x10100}); got != 0 {
				t.Fatal(got)
			}
			wantFlags := uint64(0)
			if !tc.enabled {
				wantFlags = ssDisable
			} else if tc.flags == saOnstack {
				wantFlags = ssOnstack
			}
			if got := signalGet(t, b.testBackend, 0x10108); got != wantFlags {
				t.Fatalf("flags %d want %d", got, wantFlags)
			}
			image, _ := b.MemRead(tc.wantSP+144, 24)
			beforeFlags := uint32(ssDisable)
			if tc.enabled {
				beforeFlags = 0
				if tc.initialSP >= 0x40003 {
					beforeFlags = ssOnstack
				}
			}
			if binary.LittleEndian.Uint32(image[8:]) != beforeFlags {
				t.Fatal("uc_stack flags")
			}
			if got := c.ReturnSignal(); got != 0 {
				t.Fatal(got)
			}
			if b.regs[emu.RegSP] != tc.initialSP || !b.saved.freed {
				t.Fatal("restore failed")
			}
		})
	}
}

func TestSignalAltstackIsolationExitAndFailure(t *testing.T) {
	c, b := deliveryFixture(t)
	tid := 100
	c.CurrentTID = func() int { return tid }
	putAltstack(t, b.testBackend, 0x40000, 0x8000, 0)
	if got := sysSigaltstack(c, [6]uint64{0x10080}); got != 0 {
		t.Fatal(got)
	}
	c.InheritThreadState(100, 101)
	tid = 101
	if got := sysSigaltstack(c, [6]uint64{0, 0x10100}); got != 0 {
		t.Fatal(got)
	}
	if signalGet(t, b.testBackend, 0x10108) != ssDisable {
		t.Fatal("child inherited alternate stack")
	}
	putAltstack(t, b.testBackend, 0x50000, 0x8000, 0)
	if got := sysSigaltstack(c, [6]uint64{0x10080}); got != 0 {
		t.Fatal(got)
	}
	tid = 100
	signalPut(t, b.testBackend, 0x10008, saOnstack)
	if got := c.signalMasks.sigaction(c, [6]uint64{10, 0x10000, 0, 8}); got != 0 {
		t.Fatal(got)
	}
	if got := c.DeliverPendingSignal(); got != -EFAULT {
		t.Fatal(got)
	}
	if len(c.signalMasks.pending[100]) != 1 || len(c.signalMasks.active) != 0 || b.regs[emu.RegSP] != 0x24000 {
		t.Fatal("failed delivery committed")
	}
	if err := c.Mem.Map(0x40000, 0x8000, 3, "alternate"); err != nil {
		t.Fatal(err)
	}
	b.regs[emu.RegSP] = 0x40100 // mapped surrounding memory must not permit stack overflow
	if got := c.DeliverPendingSignal(); got != -EFAULT {
		t.Fatal(got)
	}
	b.regs[emu.RegSP] = 0x24000
	if got := c.DeliverPendingSignal(); got != 1 {
		t.Fatal(got)
	}
	putAltstack(t, b.testBackend, 0, 0, ssDisable)
	if got := sysSigaltstack(c, [6]uint64{0x10080}); got != -EPERM {
		t.Fatal(got)
	}
	c.ForgetThreadState(100)
	if !b.saved.freed || len(c.signalMasks.active) != 0 || len(c.signalMasks.pending[100]) != 0 {
		t.Fatal("exit frame cleanup")
	}
	if _, ok := c.signalMasks.altstack[100]; ok {
		t.Fatal("exit stack cleanup")
	}
	if c.signalMasks.altstack[101].base != 0x50000 {
		t.Fatal("exit affected another thread")
	}
}
