// Package emu defines the CPU backend abstraction — the single component that
// cannot be written in pure Go. It mirrors the surface unidbg's
// com.github.unidbg.arm.backend.Backend exposes and that unidbg uses:
// register access, guest memory map/read/write/protect, code hooks, and
// run/stop.
//
// Like unidbg, the engine is selectable. Concrete backends are compiled in via
// build tags and register themselves (see registry.go):
//
//	-tags unicorn   -> Unicorn2 via cgo, runtime-loaded libunicorn (unicorn_cgo.go)
//	-tags dynarmic  -> dynarmic JIT, statically linked C++ (dynarmic_cgo.go)
//
// Build with both to choose at run time (arg / $GONIDBG_ENGINE). Everything else
// in this module is written against this interface so it compiles and is
// testable without a C toolchain (a pure-Go build registers no backend).
package emu

import (
	"errors"
	"fmt"
)

// ErrNoBackend is returned when no CPU backend is compiled in (a pure-Go build
// with neither the `unicorn` nor the `dynarmic` build tag).
var ErrNoBackend = errors.New("emu: no CPU backend compiled in (build with -tags unicorn and/or -tags dynarmic)")

// Prot bits for mem_map / mem_protect (match Unicorn UC_PROT_*).
const (
	ProtNone  = 0
	ProtRead  = 1
	ProtWrite = 2
	ProtExec  = 4
	ProtAll   = ProtRead | ProtWrite | ProtExec
)

// Reg is an abstract ARM64 register id. Each backend translates it to its own
// numbering (e.g. unicorn.ARM64_REG_*). Keeping it abstract avoids baking
// engine-specific enum values into the rest of the code.
type Reg int

const (
	RegX0 Reg = iota
	RegX1
	RegX2
	RegX3
	RegX4
	RegX5
	RegX6
	RegX7
	RegX8
	RegX9
	RegX10
	RegX23 // used by the crypto register-dump hook in the host app
	RegSP
	RegPC
	RegLR // X30
	RegNZCV
	RegTPIDR_EL0
)

// CodeHookFunc fires for each hooked instruction/range. addr is the guest PC,
// size the instruction size. Mirrors the host app's CodeHook.hook(...).
type CodeHookFunc func(b Backend, addr uint64, size uint32)

// InterruptHookFunc fires on SVC/exception. swi is the syscall/exception id.
// The syscall handler registers one of these to service guest syscalls.
type InterruptHookFunc func(b Backend, intno uint32)

// Backend is the CPU + memory engine. A Unicorn2 cgo wrapper implements it.
type Backend interface {
	// Registers
	RegRead(reg Reg) (uint64, error)
	RegWrite(reg Reg, val uint64) error
	// ReadGPRegs returns the whole general-purpose register file in one call:
	// [0..30] = x0..x30, [31] = sp, [32] = pc, [33] = nzcv. Cheap enough to call
	// per instruction (used by the full instruction tracer); individual RegReads
	// would be far too slow across the cgo boundary.
	ReadGPRegs() ([34]uint64, error)

	// Memory
	MemMap(addr, size uint64, prot int) error
	MemUnmap(addr, size uint64) error
	MemProtect(addr, size uint64, prot int) error
	MemWrite(addr uint64, data []byte) error
	MemRead(addr uint64, size uint64) ([]byte, error)

	// Hooks
	HookCode(start, end uint64, fn CodeHookFunc) (HookHandle, error)
	HookInterrupt(fn InterruptHookFunc) (HookHandle, error)
	HookMemInvalid(fn func(b Backend, typ int, addr uint64, size int, value int64) bool) (HookHandle, error)
	HookMemWrite(start, end uint64, fn func(b Backend, addr uint64, size int, value int64)) (HookHandle, error)

	// Execution
	Start(begin, until uint64) error
	// StartCount runs at most `count` instructions (0 = unlimited), then returns
	// — used by the cooperative scheduler to preempt a thread slice. Backends
	// without an instruction limit may treat it as unlimited.
	StartCount(begin, until, count uint64) error
	Stop() error

	// SaveContext snapshots the entire guest CPU register file (all GP + SIMD
	// registers, SP, PC, PSTATE, TPIDR) into an opaque handle; RestoreContext
	// reloads it. Used to suspend and resume guest threads (fibers). A backend
	// that can't do this returns an error and the scheduler degrades to a
	// single-slice (non-resumable) run.
	SaveContext() (CPUContext, error)
	RestoreContext(CPUContext) error

	// FlushCache invalidates the engine's translated/JIT'd code cache. Call after
	// writing new code into an executable region (self-modifying code / Replace),
	// otherwise a previously executed block keeps running its stale translation.
	FlushCache() error

	Close() error
}

// RangeCacheFlusher is an optional Backend capability: invalidating only the
// translated blocks that overlap a rewritten address range, instead of every
// block.
//
// A full flush makes the engine re-translate the entire image on the next run,
// which can cost far more than the write that prompted it. Callers that know
// exactly which bytes changed should prefer this. Backends that cannot scope
// invalidation simply do not implement it, and callers fall back to FlushCache.
type RangeCacheFlusher interface {
	FlushCacheRange(addr, size uint64) error
}

// HookHandle lets a hook be removed.
type HookHandle interface{ Remove() error }

// SharedBuffer is host memory that more than one guest address range can be
// mapped onto, so every mapping observes the same bytes. The caller owns it and
// decides its lifetime; backends only point guest ranges at it.
//
// This exists because not every engine can hand back a host pointer for an
// existing mapping (unicorn exposes only begin/end/perms through uc_mem_regions,
// with no way to recover the host address), so the shared bytes must be supplied
// by the caller rather than discovered from an existing range.
type SharedBuffer interface {
	// Cap returns the buffer's size in bytes.
	Cap() uint64
	// Read copies len(p) bytes from off into p.
	Read(off uint64, p []byte) error
	// Write copies p into the buffer at off.
	Write(off uint64, p []byte) error
}

// AliasBackend is implemented by backends that can map a guest address range
// onto caller-supplied SharedBuffer memory, so a store through the guest is
// visible in the buffer and therefore in every other mapping of it.
//
// This is what real MAP_SHARED requires. Copying at map time would give each
// range private bytes that diverge on the first write, so that shortcut is not
// an acceptable substitute here.
//
// A backend that cannot do this must NOT implement the interface: callers detect
// it with a type assertion and report the mapping unsupported rather than
// pretending it is shared.
type AliasBackend interface {
	// MemMapAlias maps [addr,addr+size) onto buf starting at bufOff. Both the
	// address and the offset must be aligned. The buffer must outlive the
	// mapping; unmapping must leave it usable.
	MemMapAlias(addr uint64, buf SharedBuffer, bufOff, size uint64, prot int) error
}

// SharedBufferAllocator is implemented by backends that can hand out
// SharedBuffers. The buffer must come from the same backend that will map it,
// because it may be engine-owned or engine-aligned memory.
type SharedBufferAllocator interface {
	NewSharedBuffer(size uint64) (SharedBuffer, error)
}

// NewSharedBuffer allocates a shared buffer from b. It reports an error when the
// backend cannot alias real memory, so callers fail honestly instead of falling
// back to a copy that would silently diverge.
func NewSharedBuffer(b Backend, size uint64) (SharedBuffer, error) {
	alloc, ok := b.(SharedBufferAllocator)
	if !ok {
		return nil, fmt.Errorf("emu: backend %T cannot allocate shared buffers; MAP_SHARED unsupported", b)
	}
	return alloc.NewSharedBuffer(size)
}

// CPUContext is an opaque, backend-specific snapshot of the full guest CPU
// register file (see Backend.SaveContext). Free releases it.
type CPUContext interface{ Free() error }

// WorkCounter is implemented by backends that can measure how much guest work
// has been executed. The kernel uses it to derive guest CPU time for
// clock_gettime(CLOCK_PROCESS/THREAD_CPUTIME_ID), times() and getrusage().
//
// Two rules make this an honest measurement rather than a plausible-looking
// number:
//
//   - The value is accumulated by the engine from the guest's own execution, so
//     it is guest work. Host elapsed time is never a substitute: a guest that
//     sleeps must not appear to have consumed CPU.
//   - The unit is whatever the engine can really measure, reported by Unit(), and
//     is not silently relabeled. Engines differ (unicorn counts executed
//     instructions exactly; dynarmic accumulates its cycle model), so callers
//     convert with the backend's own scale rather than assuming instructions.
//
// A backend that cannot measure guest work must NOT implement this interface:
// callers detect that with a type assertion and report CPU time unsupported,
// instead of inventing a value.
type WorkCounter interface {
	// GuestWork returns a monotonic count of work executed since the engine was
	// created. It never decreases and is unaffected by host wall-clock time.
	GuestWork() (uint64, error)
	// Unit names what the count measures, e.g. "instructions" or "cycles".
	Unit() string
}

