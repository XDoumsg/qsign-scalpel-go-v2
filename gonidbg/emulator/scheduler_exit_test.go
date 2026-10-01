package emulator

import (
	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"testing"
)

func TestSchedulerExitScope(t *testing.T) {
	for _, num := range []uint64{kernel.SYS_exit, kernel.SYS_exit_group} {
		t.Run(map[uint64]string{kernel.SYS_exit: "exit", kernel.SYS_exit_group: "exit_group"}[num], func(t *testing.T) {
			b := &futexTestBackend{regs: make(map[emu.Reg]uint64)}
			first := &fiber{id: 1, tid: 11, state: fsRunnable, waitAddr: 123, waitBitset: 3}
			second := &fiber{id: 2, tid: 12, state: fsRunnable}
			e := &Emulator{be: b, fibers: []*fiber{first, second}}
			e.kctx = &kernel.Context{B: b, Pid: 10, CurrentTID: e.currentThreadID}
			starts := 0
			b.start = func() {
				starts++
				if e.curFiber == second {
					b.regs[emu.RegPC] = sentinel
					return
				}
				b.regs[emu.RegPC] = 0x1234
				b.regs[emu.RegX0] = 37
				b.regs[emu.RegX8] = num
				if !e.handleSchedSyscall(b, num) {
					e.kctx.Dispatch()
				}
			}
			_, err := e.RunThreads()
			if num == kernel.SYS_exit {
				if err != nil || e.kctx.Exited || starts != 2 || e.PendingThreads() != 0 {
					t.Fatalf("err=%v exited=%v starts=%d pending=%d", err, e.kctx.Exited, starts, e.PendingThreads())
				}
				if first.ctx != nil || first.waitAddr != 0 || first.waitBitset != 0 {
					t.Fatal("exited fiber retained state")
				}
				if n, err := e.RunThreads(); n != 0 || err != nil {
					t.Fatalf("done workers resumed: n=%d err=%v", n, err)
				}
			} else {
				if err == nil || !e.kctx.Exited || e.kctx.ExitCode != 37 || starts != 1 {
					t.Fatalf("err=%v exited=%v code=%d starts=%d", err, e.kctx.Exited, e.kctx.ExitCode, starts)
				}
				if _, err := e.RunThreads(); err == nil || starts != 1 {
					t.Fatal("scheduler resumed after process exit")
				}
			}
		})
	}
}

func TestSchedulerWorkerLocalRefsSurviveYieldAndClearOnExit(t *testing.T) {
	b := &futexTestBackend{regs: make(map[emu.Reg]uint64)}
	vm := dvm.NewVM()
	mainRoot := dvm.NewString(vm, "main root")
	vm.PushLocalFrame(2)
	mainFrame := dvm.NewString(vm, "main frame")
	mainExc := &dvm.Object{Value: "main exception"}
	vm.ThrowException(mainExc)
	f := &fiber{id: 1, tid: 11, state: fsRunnable}
	e := &Emulator{be: b, vm: vm, fibers: []*fiber{f}, kctx: &kernel.Context{}}
	var root, nested, global dvm.Ref
	starts := 0
	b.start = func() {
		starts++
		b.regs[emu.RegPC] = 0x1234
		if starts == 1 {
			if vm.ExceptionCheck() {
				t.Fatal("worker inherited main exception")
			}
			root = dvm.NewString(vm, "worker root")
			vm.PushLocalFrame(2)
			nested = dvm.NewString(vm, "worker frame")
			global = vm.NewGlobalRef(nested)
			vm.ThrowException(&dvm.Object{Value: "worker exception"})
			return
		}
		if vm.Deref(root) == nil || vm.Deref(nested) == nil || !vm.ExceptionCheck() {
			t.Fatal("worker state lost across yield")
		}
		if !e.handleSchedSyscall(b, kernel.SYS_exit) {
			t.Fatal("worker exit unhandled")
		}
	}
	for i := 0; i < 2; i++ {
		if _, err := e.RunThreads(); err != nil {
			t.Fatal(err)
		}
		if vm.Deref(mainRoot) == nil || vm.Deref(mainFrame) == nil || vm.ExceptionOccurred() != mainExc {
			t.Fatal("main VM state damaged")
		}
	}
	if f.localRefs != nil || f.exceptionPending || f.exception != nil || f.ctx != nil {
		t.Fatal("terminated worker state retained")
	}
	if vm.Deref(root) != nil || vm.Deref(nested) != nil || vm.Deref(global) == nil {
		t.Fatal("worker local/global cleanup incorrect")
	}
	vm.PopLocalFrame(0)
	if vm.Deref(mainRoot) == nil || vm.Deref(mainFrame) != nil {
		t.Fatal("main frame ownership not restored")
	}
}
