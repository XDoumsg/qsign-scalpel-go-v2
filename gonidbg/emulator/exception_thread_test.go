package emulator

import (
	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"testing"
)

type exceptionThreadBackend struct {
	schedulerTestBackend
	run func()
}

func (b *exceptionThreadBackend) Start(uint64, uint64) error { b.run(); return nil }
func TestFiberExceptionIsolation(t *testing.T) {
	vm := dvm.NewVM()
	main := &dvm.Object{Value: "main"}
	worker := &dvm.Object{Value: "worker"}
	vm.ThrowException(main)
	b := &exceptionThreadBackend{}
	e := &Emulator{be: b, vm: vm, kctx: &kernel.Context{}}
	f := &fiber{started: true, ctx: &schedulerTestContext{}, state: fsRunnable}
	b.run = func() {
		if vm.ExceptionCheck() {
			t.Fatal("inherited main exception")
		}
		vm.ThrowException(worker)
	}
	if err := e.runFiberSlice(f); err != nil {
		t.Fatal(err)
	}
	if vm.ExceptionOccurred() != main || f.exception != worker {
		t.Fatal("exceptions not restored/saved")
	}
	b.run = func() {
		if vm.ExceptionOccurred() != worker {
			t.Fatal("worker lost exception")
		}
		vm.ExceptionClear()
	}
	if err := e.runFiberSlice(f); err != nil {
		t.Fatal(err)
	}
	if vm.ExceptionOccurred() != main || f.exceptionPending {
		t.Fatal("worker clear affected main")
	}
}
