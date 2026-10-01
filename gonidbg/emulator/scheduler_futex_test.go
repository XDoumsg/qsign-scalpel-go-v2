package emulator

import (
	"encoding/binary"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
)

type futexTestBackend struct {
	schedulerTestBackend
	regs  map[emu.Reg]uint64
	word  uint32
	stops int
	start func()
}

func (b *futexTestBackend) RegRead(r emu.Reg) (uint64, error)  { return b.regs[r], nil }
func (b *futexTestBackend) RegWrite(r emu.Reg, v uint64) error { b.regs[r] = v; return nil }
func (b *futexTestBackend) MemRead(uint64, uint64) ([]byte, error) {
	data := make([]byte, 4)
	binary.LittleEndian.PutUint32(data, b.word)
	return data, nil
}
func (b *futexTestBackend) Stop() error                { b.stops++; return nil }
func (b *futexTestBackend) Start(uint64, uint64) error { b.start(); return nil }

func futexTestCall(t *testing.T, e *Emulator, b *futexTestBackend, op, val, mask uint64) int64 {
	t.Helper()
	b.regs[emu.RegX0] = 0x1000
	b.regs[emu.RegX1] = op
	b.regs[emu.RegX2] = val
	b.regs[emu.RegX5] = mask
	if !e.handleSchedSyscall(b, sysNRfutex) {
		t.Fatal("futex not handled")
	}
	return int64(b.regs[emu.RegX0])
}

func TestFutexWakeLimitAndBitset(t *testing.T) {
	for _, tc := range []struct {
		name            string
		op, count, mask uint64
		want            []int
	}{
		{"zero limit", futexOpWake, 0, 0, nil},
		{"one waiter", futexOpWake, 1, 0, []int{0}},
		{"all waiters", futexOpWake, 100, 0, []int{0, 1, 2}},
		{"select intersecting masks", futexOpWakeBitset, 100, 2, []int{1, 2}},
		{"limit after filtering", futexOpWakeBitset | 128, 1, 2, []int{1}},
		{"no intersection", futexOpWakeBitset, 100, 8, []int{2}},
		{"truncate mask", futexOpWakeBitset, 100, 1<<32 | 1, []int{0, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &futexTestBackend{regs: make(map[emu.Reg]uint64)}
			e := &Emulator{fibers: []*fiber{
				{state: fsWaiting, waitAddr: 0x1000, waitBitset: 1},
				{state: fsWaiting, waitAddr: 0x1000, waitBitset: 2},
				{state: fsWaiting, waitAddr: 0x1000, waitBitset: futexBitsetMatchAny},
				{state: fsWaiting, waitAddr: 0x2000, waitBitset: futexBitsetMatchAny},
				{state: fsParked, waitAddr: 0x1000, waitBitset: futexBitsetMatchAny},
			}}
			if got := futexTestCall(t, e, b, tc.op, tc.count, tc.mask); got != int64(len(tc.want)) {
				t.Fatalf("woke %d, want %d", got, len(tc.want))
			}
			for i, f := range e.fibers {
				wantWake := false
				for _, j := range tc.want {
					if i == j {
						wantWake = true
					}
				}
				if (f.state == fsRunnable) != wantWake {
					t.Errorf("fiber %d state=%d, wantWake=%v", i, f.state, wantWake)
				}
				if wantWake && (f.waitAddr != 0 || f.waitBitset != 0) {
					t.Errorf("fiber %d retains stale wait metadata", i)
				}
			}
		})
	}
}

func TestFutexWaitStoresMaskAcrossSlice(t *testing.T) {
	for _, tc := range []struct {
		name     string
		op, mask uint64
		want     uint32
	}{
		{"plain wait ignores val3", futexOpWait, 0, futexBitsetMatchAny},
		{"bitset wait", futexOpWaitBitset | 128, 1<<32 | 4, 4},
		{"realtime bitset wait", futexOpWaitBitset | 128 | 256, 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &futexTestBackend{regs: make(map[emu.Reg]uint64), word: 7}
			f := &fiber{state: fsRunnable}
			e := &Emulator{be: b, fibers: []*fiber{f}, kctx: &kernel.Context{}}
			b.start = func() {
				if got := futexTestCall(t, e, b, tc.op, 7, tc.mask); got != 0 {
					t.Fatalf("wait=%d", got)
				}
			}
			if err := e.runFiberSlice(f); err != nil {
				t.Fatal(err)
			}
			if f.state != fsWaiting || f.waitAddr != 0x1000 || f.waitBitset != tc.want || b.stops != 1 || f.ctx == nil {
				t.Fatalf("wait state=%d addr=%x mask=%x stops=%d ctx=%v", f.state, f.waitAddr, f.waitBitset, b.stops, f.ctx)
			}
			if got := futexTestCall(t, e, b, futexOpWake, 1, 0); got != 1 || f.state != fsRunnable {
				t.Fatalf("plain wake=%d state=%d", got, f.state)
			}
		})
	}
}

func TestFutexZeroBitsetEINVAL(t *testing.T) {
	for _, op := range []uint64{futexOpWaitBitset, futexOpWakeBitset, futexOpWaitBitset | 128, futexOpWakeBitset | 128, futexOpWaitBitset | 256} {
		for _, mask := range []uint64{0, 1 << 32} {
			b := &futexTestBackend{regs: make(map[emu.Reg]uint64), word: 99}
			current := &fiber{state: fsRunnable, waitBitset: 4}
			waiter := &fiber{state: fsWaiting, waitAddr: 0x1000, waitBitset: futexBitsetMatchAny}
			e := &Emulator{curFiber: current, fibers: []*fiber{waiter}}
			if got := futexTestCall(t, e, b, op, 1, mask); got != -errnoEINVAL {
				t.Fatalf("op=%d mask=%x ret=%d", op, mask, got)
			}
			if b.stops != 0 || e.yieldReason != yieldNone || current.waitBitset != 4 || waiter.state != fsWaiting {
				t.Fatal("invalid bitset changed scheduler state")
			}
		}
	}
}

func TestFutexWaitValueMismatch(t *testing.T) {
	for _, op := range []uint64{futexOpWait, futexOpWaitBitset} {
		b := &futexTestBackend{regs: make(map[emu.Reg]uint64), word: 7}
		f := &fiber{state: fsRunnable, waitBitset: 4}
		e := &Emulator{curFiber: f}
		if got := futexTestCall(t, e, b, op, 8, 2); got != -errnoEAGAIN {
			t.Fatalf("wait=%d", got)
		}
		if b.stops != 0 || e.yieldReason != yieldNone || f.waitBitset != 4 {
			t.Fatal("value mismatch parked waiter")
		}
	}
}
