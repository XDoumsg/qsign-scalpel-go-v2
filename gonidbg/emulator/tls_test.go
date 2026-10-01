package emulator

import (
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"testing"
)

type tlsSchedulerBackend struct {
	schedulerTestBackend
	e   *Emulator
	tls []uint64
}

func (b *tlsSchedulerBackend) RegRead(r emu.Reg) (uint64, error) {
	if r == emu.RegTPIDR_EL0 {
		return 0xdead, nil
	}
	return b.schedulerTestBackend.RegRead(r)
}
func (b *tlsSchedulerBackend) RegWrite(r emu.Reg, v uint64) error {
	if r == emu.RegTPIDR_EL0 {
		b.tls = append(b.tls, v)
	}
	return nil
}
func TestFiberTLSAndErrnoSelection(t *testing.T) {
	b := &tlsSchedulerBackend{}
	e := &Emulator{be: b, errno: 0x1000, mem: nil, kctx: &kernel.Context{ErrnoAddr: 0x1000}}
	b.e = e
	// Avoid allocator dependency: the scheduler must use the explicitly supplied fiber TLS.
	f := &fiber{tls: 0x3000, errno: 0x4000, started: true, ctx: &schedulerTestContext{}, state: fsRunnable}
	if err := e.runFiberSlice(f); err != nil {
		t.Fatal(err)
	}
	if len(b.tls) < 2 || b.tls[0] != 0x3000 || b.tls[len(b.tls)-1] != 0xdead {
		t.Fatalf("TLS sequence=%x", b.tls)
	}
	if e.kctx.ErrnoAddr != 0x1000 {
		t.Fatal("errno not restored")
	}
}
