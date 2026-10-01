package emulator

import (
	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/internal/emu"
	"testing"
)

type exceptionBackend struct {
	emu.Backend
	regs map[emu.Reg]uint64
}

func (b *exceptionBackend) RegRead(r emu.Reg) (uint64, error)  { return b.regs[r], nil }
func (b *exceptionBackend) RegWrite(r emu.Reg, v uint64) error { b.regs[r] = v; return nil }
func TestJNIExceptionUsesVMThrowable(t *testing.T) {
	b := &exceptionBackend{regs: map[emu.Reg]uint64{}}
	e := &Emulator{be: b, vm: dvm.NewVM()}
	ref := e.vm.NewObject(e.vm.ResolveClass("java/lang/RuntimeException"), "test")
	obj := e.vm.Deref(ref)
	e.vm.ThrowException(obj)
	e.handleJNI(jniExceptionCheck, b)
	if b.regs[emu.RegX0] != 1 {
		t.Fatal("VM exception invisible to JNI")
	}
	e.handleJNI(jniExceptionOccurred, b)
	if e.vm.Deref(dvm.Ref(b.regs[emu.RegX0])) != obj {
		t.Fatal("invalid throwable identity")
	}
	e.handleJNI(jniExceptionClear, b)
	if e.vm.ExceptionCheck() {
		t.Fatal("JNI clear did not clear VM")
	}
	b.regs[emu.RegX1] = uint64(ref)
	e.handleJNI(13, b)
	if !e.vm.ExceptionCheck() || e.vm.ExceptionOccurred() != obj {
		t.Fatal("Throw did not reach VM")
	}
}
