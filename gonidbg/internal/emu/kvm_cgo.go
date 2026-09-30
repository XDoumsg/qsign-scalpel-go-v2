//go:build kvm && linux && arm64 && cgo

package emu

/*
#cgo LDFLAGS: -pthread
#include <stdint.h>
#include <unistd.h>
#include <sys/syscall.h>
#include "kvm_shim.h"
static uint64_t gkvm_current_tid(void) { return (uint64_t)syscall(SYS_gettid); }
*/
import "C"

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"runtime/cgo"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

var kvmSignalOnce sync.Once
var kvmSignalKeep chan os.Signal

func init() { Register("kvm", newKvmBackend) }

// Reserve a dedicated signal only when KVM is selected. Go owns its handler;
// the native shim never overwrites it. Notify coalesces signals without blocking.
func kvmReserveSignal() {
	kvmSignalOnce.Do(func() {
		kvmSignalKeep = make(chan os.Signal, 1)
		signal.Notify(kvmSignalKeep, syscall.Signal(C.gkvm_stop_signal()))
	})
}

var errKvmClosed = errors.New("emu(kvm): backend is closed")

type kvmCall struct {
	fn   func() error
	done chan error
}

// Each engine owns an independent VM and an OS thread. Callbacks run on that
// thread and can reenter register/memory APIs. Stop bypasses the command queue
// so another goroutine can interrupt a vCPU inside KVM_RUN.
type kvmBackend struct {
	opMu              sync.Mutex
	mu                sync.Mutex
	e                 *C.struct_gkvm_engine
	closed            bool
	calls             chan kvmCall
	exited            chan struct{}
	owner             atomic.Uint64
	intr              InterruptHookFunc // accessed only by the owner
	intrGeneration    uint64
	invalid           func(Backend, int, uint64, int, int64) bool
	invalidGeneration uint64
	handle            cgo.Handle
}

func newKvmBackend() (Backend, error) {
	kvmReserveSignal()
	b := &kvmBackend{calls: make(chan kvmCall), exited: make(chan struct{})}
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(b.exited)
		b.owner.Store(uint64(C.gkvm_current_tid()))
		defer b.owner.Store(0)
		for call := range b.calls {
			call.done <- call.fn()
		}
	}()
	err := b.run(func() error {
		b.e = C.gkvm_new()
		if b.e == nil {
			return kvmError("create", C.GKVM_ERR)
		}
		b.handle = cgo.NewHandle(b)
		C.gkvm_set_intr_cb(b.e, C.uint64_t(b.handle))
		return nil
	})
	if err != nil {
		close(b.calls)
		<-b.exited
		return nil, err
	}
	return b, nil
}

func kvmError(op string, code C.int) error {
	if code == C.GKVM_OK {
		return nil
	}
	return fmt.Errorf("emu(kvm): %s: %s (status %d)", op, C.GoString(C.gkvm_last_error()), int(code))
}

func (b *kvmBackend) onOwner() bool {
	return b.owner.Load() != 0 && b.owner.Load() == uint64(C.gkvm_current_tid())
}

func (b *kvmBackend) run(fn func() error) error {
	if b.onOwner() {
		return fn()
	}
	b.opMu.Lock()
	defer b.opMu.Unlock()
	b.mu.Lock()
	closed := b.closed
	b.mu.Unlock()
	if closed {
		return errKvmClosed
	}
	done := make(chan error, 1)
	b.calls <- kvmCall{fn, done}
	return <-done
}

//export goKvmIntrHook
func goKvmIntrHook(id C.uint64_t, swi C.uint32_t) {
	b := cgo.Handle(id).Value().(*kvmBackend)
	if b.intr != nil {
		b.intr(b, uint32(swi))
	}
}

func kvmReg(r Reg) (C.int, error) {
	switch r {
	case RegX0, RegX1, RegX2, RegX3, RegX4, RegX5, RegX6, RegX7, RegX8, RegX9, RegX10:
		return C.int(r - RegX0), nil
	case RegX23:
		return 23, nil
	case RegSP:
		return 31, nil
	case RegPC:
		return 32, nil
	case RegNZCV:
		return 33, nil
	case RegTPIDR_EL0:
		return 34, nil
	case RegLR:
		return 35, nil
	}
	return 0, fmt.Errorf("emu(kvm): unsupported register %d", r)
}
func (b *kvmBackend) RegRead(r Reg) (uint64, error) {
	id, err := kvmReg(r)
	if err != nil {
		return 0, err
	}
	var v C.uint64_t
	err = b.run(func() error { return kvmError("reg_read", C.gkvm_reg_read(b.e, id, &v)) })
	return uint64(v), err
}
func (b *kvmBackend) RegWrite(r Reg, v uint64) error {
	id, err := kvmReg(r)
	if err != nil {
		return err
	}
	return b.run(func() error { return kvmError("reg_write", C.gkvm_reg_write(b.e, id, C.uint64_t(v))) })
}
func (b *kvmBackend) ReadGPRegs() ([34]uint64, error) {
	var out [34]uint64
	err := b.run(func() error {
		return kvmError("read_gpregs", C.gkvm_read_gpregs(b.e, (*C.uint64_t)(unsafe.Pointer(&out[0]))))
	})
	return out, err
}
func (b *kvmBackend) MemMap(addr, size uint64, prot int) error {
	return b.run(func() error {
		return kvmError("mem_map", C.gkvm_mem_map(b.e, C.uint64_t(addr), C.uint64_t(size), C.uint32_t(prot)))
	})
}
func (b *kvmBackend) MemUnmap(addr, size uint64) error {
	return b.run(func() error { return kvmError("mem_unmap", C.gkvm_mem_unmap(b.e, C.uint64_t(addr), C.uint64_t(size))) })
}
func (b *kvmBackend) MemProtect(addr, size uint64, prot int) error {
	return b.run(func() error {
		return kvmError("mem_protect", C.gkvm_mem_protect(b.e, C.uint64_t(addr), C.uint64_t(size), C.uint32_t(prot)))
	})
}
func (b *kvmBackend) MemRead(addr, size uint64) ([]byte, error) {
	if size > uint64(^uint(0)>>1) || addr+size < addr {
		return nil, errors.New("emu(kvm): invalid read range")
	}
	if size == 0 {
		return nil, nil
	}
	out := make([]byte, int(size))
	err := b.run(func() error {
		return kvmError("mem_read", C.gkvm_mem_read(b.e, C.uint64_t(addr), unsafe.Pointer(&out[0]), C.uint64_t(size)))
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
func (b *kvmBackend) MemWrite(addr uint64, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if addr+uint64(len(data)) < addr {
		return errors.New("emu(kvm): invalid write range")
	}
	return b.run(func() error {
		return kvmError("mem_write", C.gkvm_mem_write(b.e, C.uint64_t(addr), unsafe.Pointer(&data[0]), C.uint64_t(len(data))))
	})
}

func (b *kvmBackend) HookInterrupt(fn InterruptHookFunc) (HookHandle, error) {
	var generation uint64
	err := b.run(func() error { b.intrGeneration++; generation = b.intrGeneration; b.intr = fn; return nil })
	if err != nil {
		return nil, err
	}
	return &kvmInterruptHook{b, generation}, nil
}

type kvmInterruptHook struct {
	b          *kvmBackend
	generation uint64
}

func (h *kvmInterruptHook) Remove() error {
	err := h.b.run(func() error {
		if h.b.intrGeneration == h.generation {
			h.b.intr = nil
		}
		return nil
	})
	if errors.Is(err, errKvmClosed) {
		return nil
	}
	return err
}
func (b *kvmBackend) HookCode(uint64, uint64, CodeHookFunc) (HookHandle, error) {
	return nil, errors.New("emu(kvm): instruction hooks unsupported")
}

//export goKvmMemInvalidHook
func goKvmMemInvalidHook(id C.uint64_t, typ C.uint32_t, addr C.uint64_t, size C.uint32_t, value C.int64_t) C.int {
	b := cgo.Handle(id).Value().(*kvmBackend)
	if b.invalid != nil && b.invalid(b, int(typ), uint64(addr), int(size), int64(value)) {
		return 1
	}
	return 0
}
func (b *kvmBackend) HookMemInvalid(fn func(Backend, int, uint64, int, int64) bool) (HookHandle, error) {
	var generation uint64
	err := b.run(func() error { b.invalidGeneration++; generation = b.invalidGeneration; b.invalid = fn; return nil })
	if err != nil {
		return nil, err
	}
	return &kvmInvalidHook{b, generation}, nil
}

type kvmInvalidHook struct {
	b          *kvmBackend
	generation uint64
}

func (h *kvmInvalidHook) Remove() error {
	err := h.b.run(func() error {
		if h.b.invalidGeneration == h.generation {
			h.b.invalid = nil
		}
		return nil
	})
	if errors.Is(err, errKvmClosed) {
		return nil
	}
	return err
}
func (b *kvmBackend) HookMemWrite(uint64, uint64, func(Backend, uint64, int, int64)) (HookHandle, error) {
	return nil, errors.New("emu(kvm): memory-write hooks unsupported")
}
func (b *kvmBackend) Start(begin, until uint64) error {
	return b.run(func() error {
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			return errKvmClosed
		}
		err := kvmError("prepare_start", C.gkvm_prepare_start(b.e))
		b.mu.Unlock()
		if err != nil {
			return err
		}
		return kvmError("start", C.gkvm_emu_start(b.e, C.uint64_t(begin), C.uint64_t(until)))
	})
}

// Instruction budgets are not hardware instruction counters; the shared
// scheduler uses interrupt budgets. External Stop must remain available.
func (b *kvmBackend) StartCount(begin, until, count uint64) error { return b.Start(begin, until) }
func (b *kvmBackend) Stop() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.e == nil {
		return nil
	}
	return kvmError("stop", C.gkvm_emu_stop(b.e))
}
func (b *kvmBackend) FlushCache() error {
	return b.run(func() error { return kvmError("flush_cache", C.gkvm_flush_cache(b.e)) })
}
func (b *kvmBackend) SaveContext() (CPUContext, error) {
	var p unsafe.Pointer
	err := b.run(func() error {
		p = C.gkvm_context_alloc()
		if p == nil {
			return errors.New("emu(kvm): context allocation failed")
		}
		if err := kvmError("context_save", C.gkvm_context_save(b.e, p)); err != nil {
			C.gkvm_context_free(p)
			p = nil
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &kvmContext{p: p, backend: b}, nil
}
func (b *kvmBackend) RestoreContext(ctx CPUContext) error {
	c, ok := ctx.(*kvmContext)
	if !ok || c == nil || c.backend != b {
		return errors.New("emu(kvm): foreign context")
	}
	return b.run(func() error {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.p == nil {
			return errors.New("emu(kvm): freed context")
		}
		return kvmError("context_restore", C.gkvm_context_restore(b.e, c.p))
	})
}

type kvmContext struct {
	mu      sync.Mutex
	p       unsafe.Pointer
	backend *kvmBackend
}

func (c *kvmContext) Free() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.p != nil {
		C.gkvm_context_free(c.p)
		c.p = nil
	}
	return nil
}
func (b *kvmBackend) Close() error {
	if b.onOwner() {
		return errors.New("emu(kvm): close from execution callback is unsupported; stop first")
	}
	// Block further submissions before interrupting the active run. opMu ensures
	// destruction cannot overtake an active call or race a queued submission.
	b.mu.Lock()
	b.closed = true
	if b.e != nil {
		C.gkvm_emu_stop(b.e)
	}
	b.mu.Unlock()
	b.opMu.Lock()
	defer b.opMu.Unlock()
	b.mu.Lock()
	e := b.e
	b.e = nil
	b.mu.Unlock()
	if e == nil {
		return nil
	}
	done := make(chan error, 1)
	b.calls <- kvmCall{func() error { C.gkvm_free(e); b.handle.Delete(); return nil }, done}
	<-done
	close(b.calls)
	<-b.exited
	return nil
}

var _ Backend = (*kvmBackend)(nil)
