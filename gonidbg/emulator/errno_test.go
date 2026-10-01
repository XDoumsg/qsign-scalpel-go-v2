package emulator

import (
	"github.com/sisi0318/gonidbg/internal/kernel"
	"testing"
)

type errnoSchedulerBackend struct {
	schedulerTestBackend
	e    *Emulator
	seen []uint64
}

func (b *errnoSchedulerBackend) Start(uint64, uint64) error {
	b.seen = append(b.seen, b.e.kctx.ErrnoAddr)
	if b.e.currentErrnoAddr() != b.e.kctx.ErrnoAddr {
		panic("host/kernel errno mismatch")
	}
	return nil
}
func TestFiberErrnoSelectionAndRestore(t *testing.T) {
	b := &errnoSchedulerBackend{}
	e := &Emulator{be: b, errno: 0x1000, kctx: &kernel.Context{ErrnoAddr: 0x1000}}
	b.e = e
	for _, addr := range []uint64{0x2000, 0x3000, 0x2000} {
		f := &fiber{errno: addr, started: true, ctx: &schedulerTestContext{}, state: fsRunnable}
		if err := e.runFiberSlice(f); err != nil {
			t.Fatal(err)
		}
		if e.kctx.ErrnoAddr != 0x1000 || e.currentErrnoAddr() != 0x1000 {
			t.Fatal("main errno not restored")
		}
	}
	if len(b.seen) != 3 || b.seen[0] != 0x2000 || b.seen[1] != 0x3000 || b.seen[2] != 0x2000 {
		t.Fatal(b.seen)
	}
}
