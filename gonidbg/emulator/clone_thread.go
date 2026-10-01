package emulator

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/emu"
)

// clone is a raw AArch64 syscall: the child resumes after svc with x0=0,
// a caller-supplied SP and (CLONE_SETTLS) TPIDR_EL0. It is not pthread_create.
func (e *Emulator) handleClone(b emu.Backend) {
	a := syscallArgs(b)
	const (
		vm         = 0x100
		fs         = 0x200
		files      = 0x400
		sighand    = 0x800
		thread     = 0x10000
		sysvsem    = 0x40000
		settls     = 0x80000
		parentset  = 0x100000
		childclear = 0x200000
		childset   = 0x1000000
	)
	ret := int64(-38)
	defer func() { _ = b.RegWrite(emu.RegX0, uint64(ret)); e.traceHandledSyscall(sysNRclone, a, ret) }()
	flags := a[0]
	if flags & ^uint64(vm|fs|files|sighand|thread|sysvsem|settls|parentset|childclear|childset) != 0 {
		return
	}
	if flags&(vm|sighand|thread) != vm|sighand|thread || a[1] == 0 || a[1]&15 != 0 {
		ret = -22
		return
	}
	if (flags&parentset != 0 && !e.threadOutputWritable(a[2], 4)) || (flags&(childset|childclear) != 0 && !e.threadOutputWritable(a[4], 4)) {
		ret = -14
		return
	}
	parent, err := b.SaveContext()
	if err != nil {
		ret = -11
		return
	}
	defer parent.Free()
	_ = b.RegWrite(emu.RegX0, 0)
	_ = b.RegWrite(emu.RegSP, a[1])
	if flags&settls != 0 {
		_ = b.RegWrite(emu.RegTPIDR_EL0, a[3])
	}
	child, err := b.SaveContext()
	restoreErr := b.RestoreContext(parent)
	if err != nil || restoreErr != nil {
		if child != nil {
			_ = child.Free()
		}
		ret = -11
		return
	}
	pc, _ := b.RegRead(emu.RegPC)
	f := e.newFiber(pc, 0)
	f.started = true
	f.ctx = child
	f.sp = a[1]
	f.tls, _ = b.RegRead(emu.RegTPIDR_EL0)
	if flags&settls != 0 {
		f.tls = a[3]
	}
	// Raw clone has no host pthread handle/result contract.
	f.detached = true
	if flags&childclear != 0 {
		f.clearChildTID = a[4]
	}
	var word [4]byte
	binary.LittleEndian.PutUint32(word[:], uint32(f.tid))
	for _, output := range []struct{ flag, addr uint64 }{{parentset, a[2]}, {childset, a[4]}} {
		if flags&output.flag != 0 {
			if err := b.MemWrite(output.addr, word[:]); err != nil {
				f.clearChildTID = 0
				e.finishFiber(f)
				ret = -14
				return
			}
		}
	}
	ret = int64(f.tid)
}
