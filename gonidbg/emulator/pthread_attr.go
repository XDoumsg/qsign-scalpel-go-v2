package emulator

import (
	"encoding/binary"
	"fmt"

	"github.com/sisi0318/gonidbg/internal/emu"
)

// Android bionic LP64, not the build host's pthread_attr_t:
// libc/include/bits/pthread_types.h and libc/bionic/pthread_attr.cpp
// (android-10.0.0_r1). flags@0, pointer@8, size_t@16/24, int@32/36,
// reserved[16]@40. PTHREAD_STACK_MIN=16KiB, default=1MiB-32KiB.
const (
	pthreadAttrSize     = 56
	pthreadStackDefault = 1024*1024 - 32*1024
	pthreadStackMin     = 16 * 1024
)

type pthreadAttr struct {
	flags             uint32
	base, size, guard uint64
}

func defaultPthreadAttr() pthreadAttr { return pthreadAttr{size: pthreadStackDefault, guard: 4096} }

func (e *Emulator) readPthreadAttr(p uint64) (pthreadAttr, uint64) {
	if p == 0 || !e.jniReadableRange(p, pthreadAttrSize) {
		return pthreadAttr{}, 14
	}
	raw, err := e.be.MemRead(p, pthreadAttrSize)
	if err != nil || len(raw) != pthreadAttrSize {
		return pthreadAttr{}, 14
	}
	a := pthreadAttr{binary.LittleEndian.Uint32(raw), binary.LittleEndian.Uint64(raw[8:]), binary.LittleEndian.Uint64(raw[16:]), binary.LittleEndian.Uint64(raw[24:])}
	// Scheduling modes unsupported by the cooperative scheduler must not silently
	// succeed. Also rejects bionic's 0x42 destroy poison and uninitialized zero attrs.
	if a.flags&^5 != 0 || binary.LittleEndian.Uint32(raw[32:]) != 0 || binary.LittleEndian.Uint32(raw[36:]) != 0 || a.size < pthreadStackMin {
		return pthreadAttr{}, 22
	}
	return a, 0
}
func pthreadAttrHook(op string) hostFn {
	return func(e *Emulator, b emu.Backend) {
		p, _ := b.RegRead(emu.RegX0)
		x, _ := b.RegRead(emu.RegX1)
		y, _ := b.RegRead(emu.RegX2)
		code := uint64(0)
		defer func() { _ = b.RegWrite(emu.RegX0, code) }()
		if op == "init" || op == "destroy" {
			if !e.threadOutputWritable(p, pthreadAttrSize) {
				code = 14
				return
			}
			raw := make([]byte, pthreadAttrSize)
			if op == "destroy" {
				for i := range raw {
					raw[i] = 0x42
				}
			} else {
				binary.LittleEndian.PutUint64(raw[16:], pthreadStackDefault)
				binary.LittleEndian.PutUint64(raw[24:], 4096)
			}
			if b.MemWrite(p, raw) != nil {
				code = 14
			}
			return
		}
		a, c := e.readPthreadAttr(p)
		if c != 0 {
			code = c
			return
		}
		put := func(addr, v, n uint64) bool {
			if !e.threadOutputWritable(addr, n) {
				code = 14
				return false
			}
			var raw [8]byte
			binary.LittleEndian.PutUint64(raw[:], v)
			if b.MemWrite(addr, raw[:n]) != nil {
				code = 14
				return false
			}
			return true
		}
		switch op {
		case "getdetachstate":
			put(x, uint64(a.flags&1), 4)
		case "getstacksize":
			put(x, a.size, 8)
		case "getguardsize":
			put(x, a.guard, 8)
		case "getstack":
			if !e.threadOutputWritable(x, 8) || !e.threadOutputWritable(y, 8) {
				code = 14
				return
			}
			if put(x, a.base, 8) {
				put(y, a.size, 8)
			}
		case "setdetachstate":
			// int arguments are carried in w1; upper register bits are unspecified.
			if uint32(x) > 1 {
				code = 22
				return
			}
			put(p, uint64(a.flags&^1|uint32(x)), 4)
		case "setstacksize":
			if x < pthreadStackMin {
				code = 22
				return
			}
			put(p+16, x, 8)
		case "setguardsize":
			put(p+24, x, 8)
		case "setstack":
			if x%4096 != 0 || y%4096 != 0 || y < pthreadStackMin || x+y < x {
				code = 22
				return
			}
			if !e.threadOutputWritable(p+8, 16) {
				code = 14
				return
			}
			var raw [16]byte
			binary.LittleEndian.PutUint64(raw[:], x)
			binary.LittleEndian.PutUint64(raw[8:], y)
			if b.MemWrite(p+8, raw[:]) != nil {
				code = 14
			}
		}
	}
}

// ownedThreadMap is never used for a caller's stack or clone's SP/TLS.
type ownedThreadMap struct{ addr, size uint64 }

func (e *Emulator) releaseThreadMaps(f *fiber) {
	var remaining []ownedThreadMap
	for _, m := range f.ownedMaps {
		if e.be.MemUnmap(m.addr, m.size) != nil {
			remaining = append(remaining, m)
			continue
		}
		e.mem.Munmap(m.addr, m.size)
	}
	f.ownedMaps = remaining
}
func (e *Emulator) validPthreadStack(a pthreadAttr) bool {
	if a.size < pthreadStackMin || a.size > ^uint64(0)-4095 {
		return false
	}
	if a.base != 0 {
		return a.base+a.size >= a.base && e.jniReadableRange(a.base, a.size) && e.threadOutputWritable(a.base, a.size)
	}
	return a.guard <= ^uint64(0)-4095 && ((a.size+4095)&^uint64(4095)) <= ^uint64(0)-((a.guard+4095)&^uint64(4095))
}

func (e *Emulator) newPthreadFiber(routine, arg uint64, a pthreadAttr) (f *fiber, err error) {
	if e.kctx != nil && a.size > e.kctx.StackLimit() {
		return nil, fmt.Errorf("stack resource limit")
	}
	if a.size < pthreadStackMin || a.size > ^uint64(0)-4095 {
		return nil, fmt.Errorf("invalid stack size")
	}
	// Round internal allocations up, but never extend a caller-owned stack.
	size := (a.size + 4095) &^ uint64(4095)
	guard := uint64(0)
	if a.base == 0 {
		if a.guard > ^uint64(0)-4095 {
			return nil, fmt.Errorf("guard overflow")
		}
		guard = (a.guard + 4095) &^ uint64(4095)
		if size > ^uint64(0)-guard {
			return nil, fmt.Errorf("stack mapping overflow")
		}
	} else if a.base+a.size < a.base || !e.jniReadableRange(a.base, a.size) || !e.threadOutputWritable(a.base, a.size) {
		return nil, fmt.Errorf("invalid caller stack")
	}
	f = &fiber{routine: routine, arg: arg, state: fsRunnable, detached: a.flags&1 != 0}
	defer func() {
		if err != nil {
			e.releaseThreadMaps(f)
		}
	}()
	alloc := func(n uint64, prot int) (uint64, error) {
		if e.kctx != nil && !e.kctx.CanAllocateAddressSpace(n) {
			return 0, fmt.Errorf("address space limit")
		}
		p, err := e.mem.MmapChecked(n, prot, "[pthread]")
		if err != nil {
			return 0, err
		}
		if err = e.be.MemMap(p, n, prot); err != nil {
			e.mem.Munmap(p, n)
			return 0, err
		}
		f.ownedMaps = append(f.ownedMaps, ownedThreadMap{p, n})
		return p, nil
	}
	base := a.base
	if base == 0 {
		base, err = alloc(size+guard, emu.ProtRead|emu.ProtWrite)
		if err != nil {
			return f, err
		}
		if guard != 0 {
			if err = e.be.MemProtect(base, guard, emu.ProtNone); err != nil {
				return f, err
			}
			if err = e.mem.Protect(base, guard, emu.ProtNone); err != nil {
				return f, err
			}
			base += guard
		}
	}
	f.sp = (base + a.size) &^ uint64(15)
	f.errno, err = alloc(4096, emu.ProtRead|emu.ProtWrite)
	if err != nil {
		return f, err
	}
	f.tls, err = alloc(tlsSize, emu.ProtRead|emu.ProtWrite)
	if err != nil {
		return f, err
	}
	if err = putU64(e.be, f.tls, f.tls); err != nil {
		return f, err
	}
	if err = putU64(e.be, f.tls+8, f.tls+0x1000); err != nil {
		return f, err
	}
	if g, readErr := e.be.MemRead(tlsBase+40, 8); readErr == nil && len(g) == 8 {
		if err = e.be.MemWrite(f.tls+40, g); err != nil {
			return f, err
		}
	}
	e.nextFiberID++
	f.id = e.nextFiberID
	f.tid = e.threadIDForFiber(f.id)
	if e.kctx != nil {
		e.kctx.InheritThreadState(e.currentThreadID(), f.tid)
	}
	e.fibers = append(e.fibers, f)
	return f, nil
}
