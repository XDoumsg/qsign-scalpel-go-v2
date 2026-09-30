//go:build hypervisor && darwin && arm64

// Real CPU backend #3: emu.Backend over Apple's Hypervisor.framework, ported
// from unidbg's backend/hypervisor. Registered as engine "hypervisor"; select it
// with -engine hypervisor / $GONIDBG_ENGINE=hypervisor on a binary built with
// -tags hypervisor. See docs/gsign/evidence/hypervisor-unidbg-design.md.
//
// Unlike the unicorn and dynarmic backends this is not an interpreter or a JIT:
// the guest's ARM64 instructions run on the real CPU. That makes it the fastest
// ARM64 backend, and it also means it is only available on Apple Silicon macOS.
//
// Two consequences shape this file:
//
//   - hv_vcpu_* must be called on the thread that created the vCPU, so every
//     method pins its goroutine with runtime.LockOSThread around the call.
//   - One VM per process shares a single IPA -> host address space, so two
//     emulators must never be given the same base address. The shim refcounts
//     shared pages to keep that safe; see hv_mem_map.
//
// Running it requires the com.apple.security.hypervisor entitlement. An ad-hoc
// codesign is rejected by AMFI (HV_DENIED); unidbg's answer is to sign the
// binary with ldid, and during development launching under lldb is permitted.
package emu

/*
#cgo LDFLAGS: -framework Hypervisor
#include <stdlib.h>
#include <pthread.h>
static uint64_t hv_thread_id(void) { uint64_t id = 0; pthread_threadid_np(NULL, &id); return id; }
#include "hv_shim.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"maps"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"
)

func init() { Register("hypervisor", newHypervisorBackend) }

// errHvClosed is returned by any call that arrives after Close. The emulator
// tears a backend down while other goroutines may still be unwinding through it.
var errHvClosed = errors.New("emu(hypervisor): backend is closed")

// errHvUnmapped mirrors HV_ERR_UNMAPPED: the shim's write path reports an
// address outside every mapped page distinctly, so MemWrite can grow the
// mapping and retry instead of failing.
var errHvUnmapped = errors.New("emu(hypervisor): address is not mapped")

// Hypervisor.framework requires every hv_vcpu_* call to happen on the thread
// that created the vCPU. Go schedules goroutines across OS threads freely
// (LockOSThread only pins the goroutine that calls it, and the emulator calls
// the backend from whichever goroutine happens to be servicing a guest thread),
// so the owning thread is captured in run() below and all engine work is
// forwarded to it. Skipping this makes calls fail with HV_BAD_ARGUMENT
// (0xfae94003) as soon as a second goroutine touches the backend.
func (b *hypervisorBackend) bind() {
	// No-op: run() guarantees the owning thread. Kept so call sites read the
	// same as the other backends.
}

// hvCall is one unit of work for the owning thread.
type hvCall struct {
	fn   func() error
	done chan error
}

// run executes fn on the goroutine that created the vCPU, propagating its error.
// It is safe to call from any goroutine, and re-entrant calls from the owning
// goroutine (the guest's own callbacks) run inline to avoid self-deadlock.
func (b *hypervisorBackend) run(fn func() error) error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return errHvClosed
	}
	ch := b.calls
	owner := b.owner.Load()
	b.mu.Unlock()

	// Guest callbacks (the HVC hook, and everything it calls back into: JNI
	// dispatch, replaced functions, memory reads) already execute on the
	// owning goroutine, because they run inside hv_emu_start. Running the work
	// inline there is both correct and essential: forwarding it through
	// b.calls would deadlock, since the owning goroutine is the one that would
	// have to serve it. Match the current OS thread, never a global busy flag.
	if owner != 0 && uint64(C.hv_thread_id()) == owner {
		return fn()
	}
	call := &hvCall{fn: fn, done: make(chan error, 1)}
	ch <- call
	return <-call.done
}

// serve owns the vCPU's thread for the backend's lifetime, running queued work.
//
// The `owning` flag is raised while a queued call executes, so that any backend
// method the call reaches (directly or through a guest callback) runs inline
// instead of trying to queue work behind itself.
func (b *hypervisorBackend) serve() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	b.owner.Store(uint64(C.hv_thread_id()))
	defer b.owner.Store(0)
	for call := range b.calls {
		err := call.fn()
		call.done <- err
	}
}

var (
	hvMu          sync.Mutex
	hvSeq         uint64
	hvRegSnapshot atomic.Value // map[uint64]*hvHookReg
)

type hvHookReg struct {
	be   *hypervisorBackend
	intr InterruptHookFunc
}

func hvRegister(h *hvHookReg) uint64 {
	hvMu.Lock()
	defer hvMu.Unlock()
	hvSeq++
	next := maps.Clone(hvRegistry())
	next[hvSeq] = h
	hvRegSnapshot.Store(next)
	return hvSeq
}

func hvUnregister(id uint64) {
	hvMu.Lock()
	defer hvMu.Unlock()
	next := maps.Clone(hvRegistry())
	delete(next, id)
	hvRegSnapshot.Store(next)
}

func hvRegistry() map[uint64]*hvHookReg {
	if v := hvRegSnapshot.Load(); v != nil {
		return v.(map[uint64]*hvHookReg)
	}
	return map[uint64]*hvHookReg{}
}

//export goHvIntrHook
func goHvIntrHook(cbid C.uint64_t, swi C.uint32_t) {
	if e := hvRegistry()[uint64(cbid)]; e != nil && e.intr != nil {
		e.intr(e.be, uint32(swi))
	}
}

type hypervisorBackend struct {
	mu     sync.Mutex // guards e/closed across the emulator's goroutines
	e      *C.struct_hv_engine
	closed bool
	cbs    []uint64
	once   sync.Once
	calls  chan *hvCall  // work queue for the owning thread
	owner  atomic.Uint64 // OS thread pinned for vCPU operations
	// pages absorbs the 16 KiB host page granularity the hypervisor requires
	// against the 4 KiB granularity the rest of the emulator works in.
	pages *hvPageMap
}

var hypervisorInstanceActive atomic.Bool

func newHypervisorBackend() (Backend, error) {
	if !hypervisorInstanceActive.CompareAndSwap(false, true) {
		return nil, errors.New("emu(hypervisor): only one instance per process is supported; use a worker process")
	}
	success := false
	defer func() {
		if !success {
			hypervisorInstanceActive.Store(false)
		}
	}()
	if C.hv_vm_supported() == 0 {
		return nil, errors.New("emu: hypervisor backend needs Hypervisor.framework's " +
			"_hv_vcpu_get/set_control_field, which is not exported by this OS build")
	}
	b := &hypervisorBackend{pages: newHvPageMap(), calls: make(chan *hvCall, 64)}
	// Create the vCPU from inside the owning goroutine so that it, and only it,
	// is the thread Hypervisor.framework associates with the vCPU.
	ready := make(chan error, 1)
	go b.serve()
	// Wait until serve() is parked on the channel before queueing creation.
	b.calls <- &hvCall{fn: func() error {
		e := C.hv_new()
		if e == nil {
			return errors.New("emu: hv_new failed (hypervisor engine init)")
		}
		b.e = e
		return nil
	}, done: ready}
	if err := <-ready; err != nil {
		close(b.calls)
		return nil, err
	}
	success = true
	return b, nil
}

// eng returns the live engine, or nil once the backend is closed. Every method
// goes through it: the emulator closes the backend while other goroutines may
// still hold a reference (a JNI callback finishing up, a worker unwinding), and
// calling into a freed C engine corrupts state instead of failing cleanly.
func (b *hypervisorBackend) eng() *C.struct_hv_engine {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	return b.e
}

// hvErr turns a shim status into an error carrying the shim's message.
func hvErr(op string, code C.int) error {
	if code == C.HV_OK {
		return nil
	}
	msg := C.GoString(C.hv_last_error())
	if msg == "" {
		msg = "no detail"
	}
	err := fmt.Errorf("emu(hypervisor): %s: %s", op, msg)
	if code == C.HV_ERR_UNMAPPED {
		return fmt.Errorf("%w: %s", errHvUnmapped, err)
	}
	return err
}

func hvRegMap(r Reg) C.int {
	switch r {
	case RegX0, RegX1, RegX2, RegX3, RegX4, RegX5, RegX6, RegX7, RegX8, RegX9, RegX10:
		return C.int(r - RegX0) // contiguous -> 0..10
	case RegX23:
		return 23
	case RegSP:
		return C.HVSHIM_REG_SP
	case RegPC:
		return C.HVSHIM_REG_PC
	case RegLR:
		return C.HVSHIM_REG_LR
	case RegNZCV:
		return C.HVSHIM_REG_NZCV
	case RegTPIDR_EL0:
		return C.HVSHIM_REG_TPIDR_EL0
	default:
		return -1
	}
}

func (b *hypervisorBackend) RegRead(r Reg) (uint64, error) {
	if id := hvRegMap(r); id < 0 {
		return 0, fmt.Errorf("emu(hypervisor): reg_read: unmapped register id %d", int(r))
	}
	var v uint64
	err := b.run(func() error {
		eng := b.eng()
		if eng == nil {
			return errHvClosed
		}
		var cv C.uint64_t
		if e := C.hv_reg_read(eng, hvRegMap(r), &cv); e != C.HV_OK {
			return hvErr("reg_read", e)
		}
		v = uint64(cv)
		return nil
	})
	return v, err
}

func (b *hypervisorBackend) RegWrite(r Reg, val uint64) error {
	if id := hvRegMap(r); id < 0 {
		return fmt.Errorf("emu(hypervisor): reg_write: unmapped register id %d", int(r))
	}
	return b.run(func() error {
		eng := b.eng()
		if eng == nil {
			return errHvClosed
		}
		return hvErr("reg_write", C.hv_reg_write(eng, hvRegMap(r), C.uint64_t(val)))
	})
}

func (b *hypervisorBackend) ReadGPRegs() ([34]uint64, error) {
	var out [34]uint64
	err := b.run(func() error {
		eng := b.eng()
		if eng == nil {
			return errHvClosed
		}
		if e := C.hv_read_gpregs(eng, (*C.uint64_t)(unsafe.Pointer(&out[0]))); e != C.HV_OK {
			return hvErr("read_gpregs", e)
		}
		return nil
	})
	return out, err
}

func (b *hypervisorBackend) MemMap(addr, size uint64, prot int) error {
	if size == 0 {
		return nil
	}
	toMap, toProtect := b.pages.add(addr, size, prot)
	return b.run(func() error {
		eng := b.eng()
		if eng == nil {
			return errHvClosed
		}
		for h, p := range toMap {
			if e := C.hv_mem_map(eng, C.uint64_t(h), C.uint64_t(hvPageSize), C.uint32_t(p)); e != C.HV_OK {
				return hvErr("mem_map", e)
			}
		}
		for h, p := range toProtect {
			if e := C.hv_mem_protect(eng, C.uint64_t(h), C.uint64_t(hvPageSize), C.uint32_t(p)); e != C.HV_OK {
				return hvErr("mem_protect", e)
			}
		}
		return nil
	})
}

func (b *hypervisorBackend) MemUnmap(addr, size uint64) error {
	if size == 0 {
		return nil
	}
	if !b.pages.mapped(addr, size) {
		return fmt.Errorf("emu(hypervisor): mem_unmap: 0x%x+0x%x is not fully mapped", addr, size)
	}
	toUnmap, toProtect := b.pages.remove(addr, size)
	return b.run(func() error {
		eng := b.eng()
		if eng == nil {
			return errHvClosed
		}
		for _, h := range toUnmap {
			if e := C.hv_mem_unmap(eng, C.uint64_t(h), C.uint64_t(hvPageSize)); e != C.HV_OK {
				return hvErr("mem_unmap", e)
			}
		}
		for h, p := range toProtect {
			if e := C.hv_mem_protect(eng, C.uint64_t(h), C.uint64_t(hvPageSize), C.uint32_t(p)); e != C.HV_OK {
				return hvErr("mem_protect", e)
			}
		}
		return nil
	})
}

// MemProtect is deliberately a no-op that always succeeds, matching the
// dynarmic shim ("memory is ours; protection is not enforced ... on the sign
// path"). The guest's bionic calls mprotect on sub-ranges and expects success;
// reporting an error here surfaces as -EPERM, after which libfekit retries the
// same mprotect forever and eventually stores to a page it was told it could
// not write. The hypervisor only has one permission set per 16 KiB host page
// anyway, so it cannot honour a 4 KiB-wide change faithfully.
//
// Protection is still tracked in the page map, so a later map/unmap computes
// the right permission for each host page.
func (b *hypervisorBackend) MemProtect(addr, size uint64, prot int) error {
	if size == 0 {
		return nil
	}
	b.pages.protectIfMapped(addr, size, prot)
	return nil
}

func (b *hypervisorBackend) MemWrite(addr uint64, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	return b.run(func() error {
		eng := b.eng()
		if eng == nil {
			return errHvClosed
		}
		err := hvErr("mem_write", C.hv_mem_write(eng, C.uint64_t(addr), unsafe.Pointer(&data[0]), C.uint64_t(len(data))))
		if errors.Is(err, errHvUnmapped) {
			// Match the dynarmic shim: a write to an unmapped page grows the
			// mapping instead of failing (heap and brk growth land here). The
			// page is mapped read/write and the write is retried once.
			if merr := b.mapOnDemand(addr, uint64(len(data))); merr != nil {
				return merr
			}
			return hvErr("mem_write", C.hv_mem_write(eng, C.uint64_t(addr), unsafe.Pointer(&data[0]), C.uint64_t(len(data))))
		}
		return err
	})
}

// mapOnDemand maps the 4 KiB pages covering addr..addr+size as read/write, for
// writes that land outside anything the loader mapped.
func (b *hypervisorBackend) mapOnDemand(addr uint64, size uint64) error {
	const sub = 1 << hvSubPageShift
	lo := addr &^ (sub - 1)
	hi := (addr + size + sub - 1) &^ (sub - 1)
	if hi <= lo {
		return nil
	}
	return b.MemMap(lo, hi-lo, ProtRead|ProtWrite)
}

func (b *hypervisorBackend) MemRead(addr uint64, size uint64) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}
	// Unmapped reads zero-fill rather than failing, matching the dynarmic shim,
	// whose read() memsets zeros for any page it has no mapping for. The
	// emulator's Go layers rely on that (the strlen/memcmp Replace() hooks walk
	// pointers that may legitimately be null).
	buf := make([]byte, size)
	err := b.run(func() error {
		eng := b.eng()
		if eng == nil {
			return errHvClosed
		}
		return hvErr("mem_read", C.hv_mem_read(eng, C.uint64_t(addr), unsafe.Pointer(&buf[0]), C.uint64_t(size)))
	})
	if err != nil {
		return nil, err
	}
	// The shim reads whole 16 KiB host pages, so a 4 KiB page this map has
	// dropped still returns its neighbour's bytes. Blank those spans so the
	// zero-fill contract holds at the emulator's granularity too.
	if missing := b.pages.unmappedSpans(addr, size); len(missing) > 0 {
		for i, miss := range missing {
			if !miss {
				continue
			}
			lo := uint64(i) * hvSubPageSize
			if lo >= size {
				break
			}
			hi := lo + hvSubPageSize
			if hi > size {
				hi = size
			}
			clear(buf[lo:hi])
		}
	}
	return buf, nil
}

// HookCode: this backend has no per-instruction hook. The sign path doesn't use
// code hooks (only the optional crypto register dump does), so this is a no-op
// rather than an error, matching the dynarmic backend.
func (b *hypervisorBackend) HookCode(start, end uint64, fn CodeHookFunc) (HookHandle, error) {
	return hvNoopHook{}, nil
}

func (b *hypervisorBackend) HookInterrupt(fn InterruptHookFunc) (HookHandle, error) {
	id := hvRegister(&hvHookReg{be: b, intr: fn})
	err := b.run(func() error {
		eng := b.eng()
		if eng == nil {
			return errHvClosed
		}
		C.hv_set_intr_cb(eng, C.uint64_t(id))
		return nil
	})
	if err != nil {
		return nil, err
	}
	b.cbs = append(b.cbs, id)
	return &hvHook{b, id}, nil
}

// HookMemInvalid: unmapped accesses are reported to the guest as faults through
// the normal exception path, not through a host callback. Nothing on the sign
// path installs one, so this is a no-op.
func (b *hypervisorBackend) HookMemInvalid(fn func(Backend, int, uint64, int, int64) bool) (HookHandle, error) {
	return hvNoopHook{}, nil
}

func (b *hypervisorBackend) HookMemWrite(start, end uint64, fn func(Backend, uint64, int, int64)) (HookHandle, error) {
	return nil, errors.New("emu: valid memory write hooks are unsupported by the hypervisor engine")
}

func (b *hypervisorBackend) Start(begin, until uint64) error {
	return b.run(func() error {
		eng := b.eng()
		if eng == nil {
			return errHvClosed
		}
		return hvErr("emu_start", C.hv_emu_start(eng, C.uint64_t(begin), C.uint64_t(until)))
	})
}

// StartCount has no instruction limit here; the guest runs on the real CPU and
// the scheduler preempts through the interrupt budget, as on dynarmic.
func (b *hypervisorBackend) StartCount(begin, until, count uint64) error {
	return b.Start(begin, until)
}

func (b *hypervisorBackend) Stop() error {
	return b.run(func() error {
		eng := b.eng()
		if eng == nil {
			return nil // already closed: nothing to stop
		}
		return hvErr("emu_stop", C.hv_emu_stop(eng))
	})
}

func (b *hypervisorBackend) SaveContext() (CPUContext, error) {
	var p unsafe.Pointer
	err := b.run(func() error {
		eng := b.eng()
		if eng == nil {
			return errHvClosed
		}
		p = C.hv_context_alloc()
		if p == nil {
			return hvErr("context_alloc", C.HV_ERR_NOMEM)
		}
		if e := C.hv_context_save(eng, p); e != C.HV_OK {
			C.hv_context_free(p)
			p = nil
			return hvErr("context_save", e)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &hvContext{p: p}, nil
}

func (b *hypervisorBackend) RestoreContext(ctx CPUContext) error {
	c, ok := ctx.(*hvContext)
	if !ok || c.p == nil {
		return hvErr("context_restore", C.HV_ERR)
	}
	return b.run(func() error {
		eng := b.eng()
		if eng == nil {
			return errHvClosed
		}
		return hvErr("context_restore", C.hv_context_restore(eng, c.p))
	})
}

type hvContext struct{ p unsafe.Pointer }

func (c *hvContext) Free() error {
	if c.p != nil {
		C.hv_context_free(c.p)
		c.p = nil
	}
	return nil
}

// FlushCache: the guest executes on the real CPU and there is no translated
// code cache to invalidate, so this is genuinely a no-op.
func (b *hypervisorBackend) FlushCache() error {
	return b.run(func() error {
		eng := b.eng()
		if eng == nil {
			return nil
		}
		C.hv_flush_cache(eng)
		return nil
	})
}

func (b *hypervisorBackend) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	eng := b.e
	b.e = nil
	b.closed = true
	cbs := b.cbs
	b.cbs = nil
	ch := b.calls
	b.mu.Unlock()

	for _, id := range cbs {
		hvUnregister(id)
	}
	// Free the engine on its owning thread, then stop that goroutine.
	if eng != nil {
		done := make(chan error, 1)
		ch <- &hvCall{fn: func() error { C.hv_free(eng); return nil }, done: done}
		<-done
	}
	close(ch)
	for range ch { // drain anything queued behind us
	}
	hypervisorInstanceActive.Store(false)
	return nil
}

type hvHook struct {
	b  *hypervisorBackend
	id uint64
}

func (h *hvHook) Remove() error { hvUnregister(h.id); return nil }

// hvNoopHook is this file's own no-op handle: the dynarmic backend's noopHook
// only exists under the dynarmic build tag.
type hvNoopHook struct{}

func (hvNoopHook) Remove() error { return nil }
