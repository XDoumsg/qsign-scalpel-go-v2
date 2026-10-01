package emulator

import (
	"fmt"
	"github.com/sisi0318/gonidbg/internal/emu"
)

type threadJoin struct {
	target *fiber
	output uint64
}

func (e *Emulator) threadOutputWritable(addr, size uint64) bool {
	if addr == 0 || addr+size < addr {
		return false
	}
	if e.mem == nil {
		return true
	}
	for p := addr; p < addr+size; {
		r, ok := e.mem.Find(p)
		if !ok || r.Prot&emu.ProtWrite == 0 {
			return false
		}
		end := r.End()
		if end <= p {
			return false
		}
		p = end
	}
	return true
}
func (e *Emulator) pthreadFiber(id uint64) *fiber {
	for _, f := range e.fibers {
		if uint64(f.tid) == id && !f.reaped {
			return f
		}
	}
	return nil
}
func hostPthreadSelf(e *Emulator, b emu.Backend) {
	_ = b.RegWrite(emu.RegX0, uint64(e.currentThreadID()))
}
func hostPthreadEqual(e *Emulator, b emu.Backend) {
	a, _ := b.RegRead(emu.RegX0)
	c, _ := b.RegRead(emu.RegX1)
	v := uint64(0)
	if a == c {
		v = 1
	}
	_ = b.RegWrite(emu.RegX0, v)
}
func hostPthreadDetach(e *Emulator, b emu.Backend) {
	id, _ := b.RegRead(emu.RegX0)
	f := e.pthreadFiber(id)
	code := uint64(0)
	if f == nil {
		code = 3
	} else if f.detached || f.joiner != nil {
		code = 22
	} else {
		f.detached = true
		if f.state == fsDone {
			f.reaped = true
		}
	}
	_ = b.RegWrite(emu.RegX0, code)
}
func hostPthreadJoin(e *Emulator, b emu.Backend) {
	id, _ := b.RegRead(emu.RegX0)
	out, _ := b.RegRead(emu.RegX1)
	f := e.pthreadFiber(id)
	code := uint64(0)
	if id == uint64(e.currentThreadID()) {
		code = 35
	} else if f == nil {
		code = 3
	} else if f.detached || f.joiner != nil {
		code = 22
	} else if out != 0 && !e.threadOutputWritable(out, 8) {
		code = 14
	}
	if code != 0 {
		_ = b.RegWrite(emu.RegX0, code)
		return
	}
	// Reject cycles instead of permanently parking both threads.
	for next := f; next != nil && next.joining != nil; next = next.joining.target {
		if next.joining.target == e.curFiber {
			_ = b.RegWrite(emu.RegX0, 35)
			return
		}
	}
	j := &threadJoin{target: f, output: out}
	f.joiner = j
	if f.state == fsDone {
		_ = b.RegWrite(emu.RegX0, e.completeJoin(j))
		return
	}
	if e.curFiber != nil {
		e.curFiber.joining = j
		e.curFiber.state = fsJoining
	} else {
		e.mainJoin = j
		e.mainYield = true
	}
	_ = b.Stop()
}
func (e *Emulator) completeJoin(j *threadJoin) uint64 {
	f := j.target
	defer func() { f.joiner = nil }()
	if f.failure != nil {
		return 5
	}
	if j.output != 0 {
		if !e.threadOutputWritable(j.output, 8) {
			return 14
		}
		if err := putU64(e.be, j.output, f.result); err != nil {
			return 14
		}
	}
	f.reaped = true
	return 0
}
func hostPthreadExit(e *Emulator, b emu.Backend) {
	value, _ := b.RegRead(emu.RegX0)
	if e.curFiber != nil {
		e.curFiber.result = value
		e.curFiber.state = fsDone
	} else {
		e.exitMainThread()
	}
	_ = b.Stop()
}
func (e *Emulator) exitMainThread() {
	e.mainExited = true
	if e.kctx != nil {
		if e.kctx.ClearChildTID(e.mainClearChildTID) {
			e.wakeFutex(e.mainClearChildTID, 1, futexBitsetMatchAny)
		}
		e.kctx.ReleaseRobustList(e.currentThreadID(), func(addr uint64) { e.wakeFutex(addr, 1, futexBitsetMatchAny) })
		e.kctx.ForgetThreadState(e.currentThreadID())
	}
	e.mainClearChildTID = 0
}
func (e *Emulator) driveMainJoin() (err error) {
	j := e.mainJoin
	if j == nil {
		return fmt.Errorf("pthread_join: no pending join")
	}
	defer func() {
		if err != nil {
			j.target.joiner = nil
			e.mainJoin = nil
		}
	}()
	for rounds := 0; j.target.state != fsDone && rounds < schedMaxRounds; rounds++ {
		n, err := e.RunThreads()
		if err != nil {
			return err
		}
		if n == 0 {
			j.target.joiner = nil
			e.mainJoin = nil
			return fmt.Errorf("pthread_join: no runnable thread can complete tid %d", j.target.tid)
		}
	}
	if j.target.state != fsDone {
		return fmt.Errorf("pthread_join: scheduling budget exhausted for tid %d", j.target.tid)
	}
	e.mainJoin = nil
	return e.be.RegWrite(emu.RegX0, e.completeJoin(j))
}
