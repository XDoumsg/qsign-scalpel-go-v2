package emulator

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"testing"
)

func TestPthreadIdentityAndUnknownLifecycle(t *testing.T) {
	b := &futexTestBackend{regs: make(map[emu.Reg]uint64)}
	e := &Emulator{be: b, cfg: Config{Pid: 77}}
	b.regs[emu.RegX0] = 999
	hostPthreadDetach(e, b)
	if b.regs[emu.RegX0] != 3 {
		t.Fatalf("unknown detach=%d", b.regs[emu.RegX0])
	}
	b.regs[emu.RegX0] = 77
	hostPthreadJoin(e, b)
	if b.regs[emu.RegX0] != 35 {
		t.Fatalf("self join=%d", b.regs[emu.RegX0])
	}
	b.regs[emu.RegX0] = 77
	hostPthreadSelf(e, b)
	if b.regs[emu.RegX0] != 77 {
		t.Fatalf("self=%d", b.regs[emu.RegX0])
	}
}
func TestCloneRejectsUnsupportedFlagsAndMisalignedStack(t *testing.T) {
	b := &futexTestBackend{regs: make(map[emu.Reg]uint64)}
	e := &Emulator{be: b, cfg: Config{Pid: 77}}
	b.regs[emu.RegX0] = 0x10900
	b.regs[emu.RegX1] = 0x1001
	b.regs[emu.RegX8] = sysNRclone
	e.handleClone(b)
	if int64(b.regs[emu.RegX0]) != -22 {
		t.Fatalf("clone result=%d", int64(b.regs[emu.RegX0]))
	}
}

func TestPthreadMainJoinWaitsAndCopiesResult(t *testing.T) {
	base := &futexTestBackend{regs: make(map[emu.Reg]uint64)}
	b := &childTIDBackend{futexTestBackend: base, mem: make(map[uint64]byte)}
	f := &fiber{id: 1, tid: 78, state: fsRunnable}
	e := &Emulator{be: b, cfg: Config{Pid: 77}, fibers: []*fiber{f}, kctx: &kernel.Context{B: b, Pid: 77}}
	b.regs[emu.RegX0] = 78
	b.regs[emu.RegX1] = 0x4000
	hostPthreadJoin(e, b)
	if e.mainJoin == nil || f.reaped || b.stops != 1 {
		t.Fatal("join did not wait")
	}
	b.start = func() { b.regs[emu.RegX0] = 0xabcdef; b.regs[emu.RegPC] = sentinel }
	if err := e.driveMainJoin(); err != nil {
		t.Fatal(err)
	}
	data, _ := b.MemRead(0x4000, 8)
	if binary.LittleEndian.Uint64(data) != 0xabcdef || !f.reaped || b.regs[emu.RegX0] != 0 {
		t.Fatal("join lost worker return value")
	}
	b.regs[emu.RegX0] = 78
	hostPthreadJoin(e, b)
	if b.regs[emu.RegX0] != 3 {
		t.Fatal("joined twice")
	}
}
func TestPthreadDetachAndBlockedJoin(t *testing.T) {
	b := &futexTestBackend{regs: make(map[emu.Reg]uint64)}
	f := &fiber{tid: 78, state: fsWaiting}
	e := &Emulator{be: b, cfg: Config{Pid: 77}, fibers: []*fiber{f}, kctx: &kernel.Context{B: b, Pid: 77}}
	b.regs[emu.RegX0] = 78
	hostPthreadJoin(e, b)
	if err := e.driveMainJoin(); err == nil {
		t.Fatal("blocked join falsely succeeded")
	}
	b.regs[emu.RegX0] = 78
	hostPthreadDetach(e, b)
	if !f.detached || b.regs[emu.RegX0] != 0 {
		t.Fatal("detach")
	}
	b.regs[emu.RegX0] = 78
	hostPthreadJoin(e, b)
	if b.regs[emu.RegX0] != 22 {
		t.Fatal("detached join")
	}
	e.finishFiber(f)
	if !f.reaped {
		t.Fatal("detached thread not reaped")
	}
}
func TestMainExitKeepsWorkersSchedulable(t *testing.T) {
	b := &futexTestBackend{regs: make(map[emu.Reg]uint64)}
	f := &fiber{tid: 78, state: fsRunnable}
	e := &Emulator{be: b, cfg: Config{Pid: 77}, fibers: []*fiber{f}, kctx: &kernel.Context{B: b, Pid: 77}}
	e.handleSchedSyscall(b, sysNRexit)
	if !e.mainExited || e.guestThreadExists(77) || !e.guestThreadExists(78) {
		t.Fatal("exit scope")
	}
	b.start = func() { b.regs[emu.RegPC] = sentinel }
	if n, err := e.RunThreads(); err != nil || n != 1 {
		t.Fatalf("worker n=%d err=%v", n, err)
	}
	if _, err := e.CallFunc(0x1234); err == nil {
		t.Fatal("resumed dead main")
	}
}
