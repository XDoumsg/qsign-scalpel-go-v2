package kernel

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
)

func signalFixture(t *testing.T) (*Context, *testBackend, *signalMaskState) {
	t.Helper()
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace(), Pid: 100}
	if err := c.Mem.Map(0x10000, 4096, emu.ProtRead|emu.ProtWrite, "signal-test"); err != nil {
		t.Fatal(err)
	}
	return c, b, &signalMaskState{}
}

func signalPut(t *testing.T, b *testBackend, addr, mask uint64) {
	t.Helper()
	var data [8]byte
	binary.LittleEndian.PutUint64(data[:], mask)
	if err := b.MemWrite(addr, data[:]); err != nil {
		t.Fatal(err)
	}
}

func signalGet(t *testing.T, b *testBackend, addr uint64) uint64 {
	t.Helper()
	data, err := b.MemRead(addr, 8)
	if err != nil {
		t.Fatal(err)
	}
	return binary.LittleEndian.Uint64(data)
}

func TestSignalMaskOperationsAndAliasedOldset(t *testing.T) {
	c, b, s := signalFixture(t)
	const ptr = 0x10000
	steps := []struct {
		how, requested, old, next uint64
	}{
		{sigBlock, 3, 0, 3},
		{sigBlock, 4, 3, 7},
		{sigUnblock, 2, 7, 5},
		{sigSetmask, 1 << 63, 5, 1 << 63},
		{sigSetmask, ^uint64(0), 1 << 63, ^uint64(0) &^ (1 << 8) &^ (1 << 18)},
	}
	for _, step := range steps {
		signalPut(t, b, ptr, step.requested)
		if ret := s.procmask(c, [6]uint64{step.how, ptr, ptr, 8}); ret != 0 {
			t.Fatalf("procmask = %d", ret)
		}
		if got := signalGet(t, b, ptr); got != step.old {
			t.Fatalf("oldset = %#x, want %#x", got, step.old)
		}
		if got := s.byTID[100]; got != step.next {
			t.Fatalf("mask = %#x, want %#x", got, step.next)
		}
	}
}

func TestSignalMaskQueryAndValidation(t *testing.T) {
	c, b, s := signalFixture(t)
	s.byTID = map[int64]uint64{100: 7}
	for _, tc := range []struct {
		name string
		args [6]uint64
		want int64
	}{
		{"null set ignores how", [6]uint64{999, 0, 0x10000, 8}, 0},
		{"both null", [6]uint64{999, 0, 0, 8}, 0},
		{"libc size rejected", [6]uint64{0, 0, 0x10000, 128}, -EINVAL},
		{"zero size", [6]uint64{0, 0, 0, 0}, -EINVAL},
		{"bad how", [6]uint64{3, 0x10000, 0, 8}, -EINVAL},
		{"unmapped input", [6]uint64{0, 0x20000, 0, 8}, -EFAULT},
		{"input crosses boundary", [6]uint64{0, 0x10ffc, 0, 8}, -EFAULT},
		{"input overflow", [6]uint64{0, ^uint64(0) - 3, 0, 8}, -EFAULT},
		{"unmapped output", [6]uint64{0, 0, 0x20000, 8}, -EFAULT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ret := s.procmask(c, tc.args); ret != tc.want {
				t.Fatalf("ret = %d, want %d", ret, tc.want)
			}
			if s.byTID[100] != 7 {
				t.Fatal("query/error changed mask")
			}
		})
	}
	if got := signalGet(t, b, 0x10000); got != 7 {
		t.Fatalf("query output = %d", got)
	}
	// Kernel how is a 32-bit int; high register bits do not change SIG_BLOCK.
	signalPut(t, b, 0x10000, 8)
	if ret := s.procmask(c, [6]uint64{1 << 32, 0x10000, 0, 8}); ret != 0 || s.byTID[100] != 15 {
		t.Fatalf("C int truncation: ret=%d mask=%d", ret, s.byTID[100])
	}
}

type signalFaultBackend struct {
	*testBackend
	readFault, writeFault, shortRead bool
}

func (b *signalFaultBackend) MemRead(addr, size uint64) ([]byte, error) {
	if b.readFault {
		return nil, errors.New("signal read fault")
	}
	if b.shortRead {
		return []byte{0}, nil
	}
	return b.testBackend.MemRead(addr, size)
}

func (b *signalFaultBackend) MemWrite(addr uint64, data []byte) error {
	if b.writeFault {
		return errors.New("signal write fault")
	}
	return b.testBackend.MemWrite(addr, data)
}

func TestSignalMaskFaultOrderingAndPermissions(t *testing.T) {
	for _, tc := range []struct {
		name                             string
		prot                             int
		readFault, writeFault, shortRead bool
		out                              uint64
		wantMask                         uint64
	}{
		{"unmapped output commits", 3, false, false, false, 0x20000, 2},
		{"backend output commits", 3, false, true, false, 0x10010, 2},
		{"readonly output commits", 1, false, false, false, 0x10010, 2},
		{"writeonly input rejected", 2, false, false, false, 0, 1},
		{"noaccess input rejected", 0, false, false, false, 0, 1},
		{"backend input rejected", 3, true, false, false, 0, 1},
		{"short input rejected", 3, false, false, true, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, b, s := signalFixture(t)
			c.Mem = memory.NewSpace()
			if err := c.Mem.Map(0x10000, 4096, tc.prot, "signal-test"); err != nil {
				t.Fatal(err)
			}
			s.byTID = map[int64]uint64{100: 1}
			signalPut(t, b, 0x10000, 2)
			c.B = &signalFaultBackend{b, tc.readFault, tc.writeFault, tc.shortRead}
			if ret := s.procmask(c, [6]uint64{sigSetmask, 0x10000, tc.out, 8}); ret != -EFAULT {
				t.Fatalf("ret = %d", ret)
			}
			if got := s.byTID[100]; got != tc.wantMask {
				t.Fatalf("mask=%d want=%d", got, tc.wantMask)
			}
		})
	}
}

func TestSignalMaskThreadInheritanceAndIsolation(t *testing.T) {
	c, b, s := signalFixture(t)
	tid := 100
	c.CurrentTID = func() int { return tid }
	signalPut(t, b, 0x10000, 3)
	if ret := s.procmask(c, [6]uint64{sigSetmask, 0x10000, 0, 8}); ret != 0 {
		t.Fatal(ret)
	}
	s.inherit(100, 101)
	tid = 101
	signalPut(t, b, 0x10000, 1)
	if ret := s.procmask(c, [6]uint64{sigUnblock, 0x10000, 0, 8}); ret != 0 {
		t.Fatal(ret)
	}
	if s.byTID[100] != 3 || s.byTID[101] != 2 {
		t.Fatal(s.byTID)
	}
	var other signalMaskState
	if ret := other.procmask(c, [6]uint64{0, 0, 0x10000, 8}); ret != 0 {
		t.Fatal(ret)
	}
	if got := signalGet(t, b, 0x10000); got != 0 {
		t.Fatalf("cross-context mask = %d", got)
	}
	s.forget(101)
	if _, ok := s.byTID[101]; ok {
		t.Fatal("thread state retained after forget")
	}
	if s.byTID[100] != 3 {
		t.Fatal("forget modified parent")
	}
}
