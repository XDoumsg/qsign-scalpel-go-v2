package kernel

import (
	"bytes"
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/emu"
)

// This bridge supports a single active handler per TID, ordinary/alternate stacks,
// SA_SIGINFO/SA_NODEFER/SA_ONSTACK, and an immutable ucontext snapshot. The opaque backend
// context preserves SIMD and TLS too; editing ucontext is explicitly rejected.
const signalFrameSize = 4688

type signalFrame struct {
	cpu      emu.CPUContext
	mask, sp uint64
	image    []byte
	altstack signalAltstack
}

func (c *Context) SetSignalRestorer(addr uint64) { c.signalMasks.restorer = addr }

// DeliverPendingSignal runs only with the target TID's CPU context loaded at
// a safe boundary (after syscall return registers have been written).
func (c *Context) DeliverPendingSignal() int64 {
	s, tid := &c.signalMasks, c.tid()
	if _, ok := s.active[tid]; ok {
		return 0
	}
	if s.restorer == 0 {
		return 0
	}
	queue := s.pending[tid]
	selected := -1
	for i, sig := range queue {
		if s.byTID[tid]&(uint64(1)<<(sig-1)) == 0 && (selected < 0 || sig < queue[selected]) {
			selected = i
		}
	}
	if selected < 0 {
		return 0
	}
	sig := queue[selected]
	action := s.actions[sig]
	handler, flags := binary.LittleEndian.Uint64(action.raw[:]), binary.LittleEndian.Uint64(action.raw[8:])
	if handler == 1 {
		s.pending[tid] = append(queue[:selected], queue[selected+1:]...)
		return 0
	}
	if handler == 0 || flags & ^uint64(supportedSignalFlags) != 0 {
		return -ENOSYS
	}
	if !mappedRange(c, handler, 4, emu.ProtExec) {
		return -EFAULT
	}
	regs, err := c.B.ReadGPRegs()
	if err != nil {
		return -EFAULT
	}
	stack := s.altstack[tid]
	top := regs[31]
	onAltstack := stack.contains(top)
	if flags&saOnstack != 0 && stack.size != 0 && !onAltstack {
		top = stack.base + stack.size
		onAltstack = true
	}
	if top < signalFrameSize {
		return -EFAULT
	}
	sp := (top - signalFrameSize) &^ uint64(15)
	// Do not spill a frame below the registered alternate stack even when
	// adjacent memory happens to be writable. Existing alternate SPs continue
	// downward instead of restarting at the top.
	if onAltstack && (sp <= stack.base || sp-stack.base > stack.size) {
		return -EFAULT
	}
	if !mappedRange(c, sp, signalFrameSize, emu.ProtWrite) {
		return -EFAULT
	}
	image := make([]byte, signalFrameSize)
	binary.LittleEndian.PutUint32(image, uint32(sig))
	binary.LittleEndian.PutUint32(image[8:], 0xfffffffa)
	binary.LittleEndian.PutUint32(image[16:], uint32(c.Pid))
	binary.LittleEndian.PutUint32(image[20:], uint32(c.uid()))
	// arm64 rt_sigframe: siginfo[128], ucontext (mask offset40,
	// mcontext offset176); fault_address followed by x0..x30/sp/pc/pstate.
	stack.encode(image[144:168], regs[31]) // ucontext.uc_stack describes interrupted SP
	binary.LittleEndian.PutUint64(image[168:], s.byTID[tid])
	for i, v := range regs {
		binary.LittleEndian.PutUint64(image[312+i*8:], v)
	}
	if err := c.B.MemWrite(sp, image); err != nil {
		return -EFAULT
	}
	cpu, err := c.B.SaveContext()
	if err != nil {
		return -EFAULT
	}
	for _, rv := range []struct {
		r emu.Reg
		v uint64
	}{{emu.RegSP, sp}, {emu.RegX0, sig}, {emu.RegX1, sp}, {emu.RegX2, sp + 128}, {emu.RegLR, s.restorer}, {emu.RegPC, handler}} {
		if err := c.B.RegWrite(rv.r, rv.v); err != nil {
			_ = c.B.RestoreContext(cpu)
			_ = cpu.Free()
			return -EFAULT
		}
	}
	if s.active == nil {
		s.active = make(map[int64]signalFrame)
	}
	s.active[tid] = signalFrame{cpu: cpu, mask: s.byTID[tid], sp: sp, image: image, altstack: stack}
	if s.byTID == nil {
		s.byTID = make(map[int64]uint64)
	}
	s.byTID[tid] |= binary.LittleEndian.Uint64(action.raw[24:])
	if flags&saNodefer == 0 {
		s.byTID[tid] |= uint64(1) << (sig - 1)
	}
	if flags&saResethand != 0 {
		// Reset only the disposition, preserving flags/mask for sigaction queries.
		binary.LittleEndian.PutUint64(action.raw[:], 0)
		s.actions[sig] = action
	}
	s.pending[tid] = append(queue[:selected], queue[selected+1:]...)
	return 1
}

// ReturnSignal must bypass ordinary Dispatch: successful restore includes x0.
func (c *Context) ReturnSignal() int64 {
	s, tid := &c.signalMasks, c.tid()
	f, ok := s.active[tid]
	if !ok {
		return -EINVAL
	}
	sp, err := c.B.RegRead(emu.RegSP)
	if err != nil || sp != f.sp {
		return -EFAULT
	}
	// Host backend reads can bypass guest page permissions.
	if !mappedRange(c, sp, signalFrameSize, emu.ProtRead) {
		return -EFAULT
	}
	image, err := c.B.MemRead(sp, signalFrameSize)
	if err != nil {
		return -EFAULT
	}
	if !bytes.Equal(image, f.image) {
		return -ENOSYS
	}
	if err := c.B.RestoreContext(f.cpu); err != nil {
		return -EFAULT
	}
	s.byTID[tid] = f.mask
	// rt_sigreturn restores uc_stack too, from our immutable host snapshot.
	if s.altstack == nil {
		s.altstack = make(map[int64]signalAltstack)
	}
	s.altstack[tid] = f.altstack
	delete(s.active, tid)
	_ = f.cpu.Free()
	return 0
}

// ReleaseSignalFrames releases suspended handlers before their backend is closed.
// Each saved context is independent of the scheduler's fiber context.
func (c *Context) ReleaseSignalFrames() {
	for tid := range c.signalMasks.active {
		c.ReleaseSignalFrame(int(tid))
	}
}

// ReleaseSignalFrame frees only this TID's abandoned frame on call failure.
func (c *Context) ReleaseSignalFrame(tid int) {
	s := &c.signalMasks
	if f, ok := s.active[int64(tid)]; ok {
		s.byTID[int64(tid)] = f.mask
		_ = f.cpu.Free()
		delete(s.active, int64(tid))
	}
}
