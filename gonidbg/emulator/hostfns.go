package emulator

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/sisi0318/gonidbg/internal/emu"
)

const (
	atNull        = 0
	atPHDR        = 3
	atPHENT       = 4
	atPHNUM       = 5
	atPAGESZ      = 6
	atBASE        = 7
	atFLAGS       = 8
	atENTRY       = 9
	atUID         = 11
	atEUID        = 12
	atGID         = 13
	atEGID        = 14
	atPLATFORM    = 15
	atHWCAP       = 16
	atCLKTCK      = 17
	atSECURE      = 23
	atRANDOM      = 25
	atHWCAP2      = 26
	atEXECFN      = 31
	atSYSINFOEHDR = 33
)

// registerHostFns registers libc functions we implement in Go because bionic's
// versions need a fully bootstrapped libc (which we don't run). They override
// the real bionic exports during symbol resolution. Add more here as the .so
// exercises libc internals (e.g. __system_property_get, pthread_once, ...).
func registerHostFns(e *Emulator) error {
	const (
		kqAuxvPage   = 0x7fc1520000
		kqAuxvSize   = 0x30000
		kqAtRandom   = 0x7fc15207d8
		kqAtPlatform = 0x7fc15207f8
		kqAtExecfn   = 0x7fc1521fe9
	)
	// KQ/unidbg places AT_RANDOM/AT_PLATFORM/AT_EXECFN payloads on its
	// Android stack, not in the mmap allocator. Some native probes compare the
	// pointer shape as well as the pointed-to bytes, so keep these auxv payloads
	// in the same high stack-ish range KQ reports.
	random, err := e.randomBytes(atRandomSize)
	if err != nil {
		return fmt.Errorf("initialize AT_RANDOM: %w", err)
	}
	if err := e.mem.Map(kqAuxvPage, kqAuxvSize, emu.ProtRead|emu.ProtWrite, "[auxv-stack]"); err != nil {
		return fmt.Errorf("reserve auxv stack: %w", err)
	}
	if err := e.be.MemMap(kqAuxvPage, kqAuxvSize, emu.ProtRead|emu.ProtWrite); err != nil {
		e.mem.Munmap(kqAuxvPage, kqAuxvSize)
		return fmt.Errorf("map auxv stack: %w", err)
	}
	for _, payload := range []struct {
		addr uint64
		data []byte
	}{
		{kqAtRandom, random},
		{kqAtPlatform, []byte("aarch64\x00")},
		{kqAtExecfn, []byte("/system/bin/app_process64\x00")},
	} {
		if err := e.be.MemWrite(payload.addr, payload.data); err != nil {
			if cleanupErr := e.be.MemUnmap(kqAuxvPage, kqAuxvSize); cleanupErr != nil {
				return fmt.Errorf("write auxv payload at %#x: %w (unmap: %v)", payload.addr, err, cleanupErr)
			}
			e.mem.Munmap(kqAuxvPage, kqAuxvSize)
			return fmt.Errorf("write auxv payload at %#x: %w", payload.addr, err)
		}
	}
	// Publish guest virtual pointers only after all payload writes succeed.
	e.atRandom = kqAtRandom
	platform := uint64(kqAtPlatform)
	execfn := uint64(kqAtExecfn)
	uid := uint64(10000)
	if e.cfg.UID > 0 {
		uid = uint64(uint32(e.cfg.UID))
	}
	const (
		kqLR        = 0x800000000
		kqVDSO      = 0x06000000
		kqMMapBase  = 0x20000000
		kqHWCAP     = 1155071
		kqPHENT     = 56
		kqPHNUM     = 10
		kqClockTick = 100
	)
	auxvEntries := [][2]uint64{
		{atSYSINFOEHDR, kqVDSO},
		{atHWCAP, kqHWCAP},
		{atPAGESZ, 0x1000},
		{atCLKTCK, kqClockTick},
		{atPHDR, kqLR + 0x2000},
		{atPHENT, kqPHENT},
		{atPHNUM, kqPHNUM},
		{atBASE, kqMMapBase},
		{atFLAGS, 0},
		{atENTRY, kqLR + 0x4000},
		{atUID, uid},
		{atEUID, uid},
		{atGID, uid},
		{atEGID, uid},
		{atSECURE, 0},
		{atRANDOM, e.atRandom},
		{atEXECFN, execfn},
		{atPLATFORM, platform},
	}
	e.auxv = make(map[uint64]uint64, len(auxvEntries))
	for _, entry := range auxvEntries {
		e.auxv[entry[0]] = entry[1]
	}
	e.fs.SetUID(int32(uid))
	e.fs.SetAuxv(auxvEntries)
	e.dumpAuxvIfRequested(auxvEntries)

	e.hostByName["getauxval"] = hostGetauxval
	e.hostByName["__errno"] = hostErrno
	e.hostByName["dladdr"] = hostDladdr

	// Host pthread handles identify cooperative scheduler fibers.
	e.hostByName["pthread_create"] = hostPthreadCreate
	e.hostByName["pthread_join"] = hostPthreadJoin
	e.hostByName["pthread_detach"] = hostPthreadDetach
	e.hostByName["pthread_exit"] = hostPthreadExit
	e.hostByName["pthread_self"] = hostPthreadSelf
	e.hostByName["pthread_equal"] = hostPthreadEqual
	for _, op := range []string{"init", "destroy", "getdetachstate", "setdetachstate", "getstack", "setstack", "getstacksize", "setstacksize", "getguardsize", "setguardsize"} {
		e.hostByName["pthread_attr_"+op] = pthreadAttrHook(op)
	}

	// __system_property_get: only override (for the loaded .so) when the host app
	// supplies a provider; otherwise leave it to the bundled /dev/__properties__.
	if e.cfg.PropertyProvider != nil {
		e.hostByName["__system_property_get"] = hostSystemPropertyGet
	}
	return nil
}

// hostSystemPropertyGet implements __system_property_get(name, value) via
// Config.PropertyProvider: write the value (NUL-terminated, PROP_VALUE_MAX-1)
// and return its length, or 0 when the provider doesn't supply the key.
func hostSystemPropertyGet(e *Emulator, b emu.Backend) {
	namePtr, _ := b.RegRead(emu.RegX0)
	buf, _ := b.RegRead(emu.RegX1)
	name, _ := e.ReadCStr(namePtr)
	v, ok := e.cfg.PropertyProvider(name)
	if !ok {
		if buf != 0 {
			_ = e.be.MemWrite(buf, []byte{0})
		}
		_ = b.RegWrite(emu.RegX0, 0)
		return
	}
	if len(v) > 91 { // PROP_VALUE_MAX (92) minus the NUL
		v = v[:91]
	}
	if buf != 0 {
		_ = e.be.MemWrite(buf, append([]byte(v), 0))
	}
	_ = b.RegWrite(emu.RegX0, uint64(len(v)))
}

// hostPthreadCreate(thread*, attr, start, arg) registers the start routine as a
// scheduler fiber (its own stack + CPU context) and returns success with a fake
// tid. We can't run guest threads concurrently, so the fiber runs cooperatively
// later, when RunThreads drives the scheduler (see scheduler.go).
func hostPthreadCreate(e *Emulator, b emu.Backend) {
	thr, _ := b.RegRead(emu.RegX0)
	routine, _ := b.RegRead(emu.RegX2)
	arg, _ := b.RegRead(emu.RegX3)
	attr, _ := b.RegRead(emu.RegX1)
	a := defaultPthreadAttr()
	if attr != 0 {
		var code uint64
		a, code = e.readPthreadAttr(attr)
		if code != 0 {
			_ = b.RegWrite(emu.RegX0, code)
			return
		}
	}
	if routine == 0 {
		_ = b.RegWrite(emu.RegX0, 22)
		return
	}
	if !e.validPthreadStack(a) {
		_ = b.RegWrite(emu.RegX0, 22)
		return
	}
	if !e.threadOutputWritable(thr, 8) {
		_ = b.RegWrite(emu.RegX0, 14)
		return
	}
	f, err := e.newPthreadFiber(routine, arg, a)
	if err != nil {
		_ = b.RegWrite(emu.RegX0, 11) // EAGAIN: thread resources unavailable
		return
	}
	if e.cfg.Verbose {
		fmt.Printf("[pthread_create] fiber %d routine=0x%x (%s) arg=0x%x\n", f.id, routine, e.NearestSym(routine), arg)
	}
	if err := putU64(b, thr, uint64(f.tid)); err != nil {
		f.detached = true
		e.finishFiber(f)
		_ = b.RegWrite(emu.RegX0, 14)
		return
	}
	_ = b.RegWrite(emu.RegX0, 0)
	if e.mainYieldThreadSlices() > 0 && e.curFiber == nil {
		e.mainYield = true
		_ = b.Stop()
	}
}

func hostRet0(e *Emulator, b emu.Backend) { _ = b.RegWrite(emu.RegX0, 0) }

func (e *Emulator) currentErrnoAddr() uint64 {
	if e.curFiber != nil && e.curFiber.errno != 0 {
		return e.curFiber.errno
	}
	return e.errno
}

func hostErrno(e *Emulator, b emu.Backend) {
	_ = b.RegWrite(emu.RegX0, e.currentErrnoAddr())
}

// hostGetauxval implements getauxval(type) without bionic's __libc_auxv.
func hostGetauxval(e *Emulator, b emu.Backend) {
	t, _ := b.RegRead(emu.RegX0)
	v := uint64(0)
	if e.auxv != nil {
		v = e.auxv[t]
	}
	_ = b.RegWrite(emu.RegX0, v)
}

func (e *Emulator) dumpAuxvIfRequested(entries [][2]uint64) {
	path := strings.TrimSpace(os.Getenv("GONIDBG_AUXV_TRACE"))
	if path == "" {
		return
	}
	auxv := make([]byte, 0, (len(entries)+1)*16)
	for _, entry := range entries {
		var pair [16]byte
		binary.LittleEndian.PutUint64(pair[0:8], entry[0])
		binary.LittleEndian.PutUint64(pair[8:16], entry[1])
		auxv = append(auxv, pair[:]...)
	}
	auxv = append(auxv, make([]byte, 16)...)
	random, _ := e.be.MemRead(e.atRandom, 16)
	out := fmt.Sprintf("auxv=%s\nat_random_ptr=0x%x\nat_random_16=%s\n",
		hex.EncodeToString(auxv), e.atRandom, hex.EncodeToString(random))
	if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "[auxv-dump] write %s: %v\n", path, err)
	}
}
