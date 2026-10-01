package kernel

import (
	"github.com/sisi0318/gonidbg/internal/emu"
	"testing"
)

type exitTestBackend struct {
	*testBackend
	stops int
}

func (b *exitTestBackend) Stop() error { b.stops++; return nil }

func TestExitSyscallScope(t *testing.T) {
	for _, tc := range []struct {
		name    string
		num     uint64
		tid     int
		process bool
	}{
		{"worker exit", SYS_exit, 11, false},
		{"worker exit_group", SYS_exit_group, 11, true},
		{"main exit", SYS_exit, 10, true},
		{"main exit_group", SYS_exit_group, 10, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &exitTestBackend{testBackend: newTestBackend()}
			c := &Context{B: b, Pid: 10, CurrentTID: func() int { return tc.tid }}
			c.signalMasks.byTID = map[int64]uint64{10: 2, 11: 4, 12: 8}
			c.prctl.names = map[int64][16]byte{10: {'m'}, 11: {'w'}, 12: {'s'}}
			b.regs[emu.RegX8] = tc.num
			b.regs[emu.RegX0] = 37
			c.Dispatch()
			if b.stops != 1 || c.Exited != tc.process {
				t.Fatalf("stops=%d Exited=%v", b.stops, c.Exited)
			}
			if tc.process && c.ExitCode != 37 {
				t.Fatalf("exit code=%d", c.ExitCode)
			}
			if !tc.process {
				if c.ExitCode != 0 {
					t.Fatal("worker changed process exit code")
				}
				if _, ok := c.signalMasks.byTID[11]; ok {
					t.Fatal("worker mask retained")
				}
				if _, ok := c.prctl.names[11]; ok {
					t.Fatal("worker name retained")
				}
				if c.signalMasks.byTID[10] != 2 || c.signalMasks.byTID[12] != 8 || c.prctl.names[10][0] != 'm' || c.prctl.names[12][0] != 's' {
					t.Fatal("other thread state changed")
				}
			}
		})
	}
}
