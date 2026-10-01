package emulator

import (
	"fmt"
	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"github.com/sisi0318/gonidbg/internal/loader"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
	"math/rand"
	"path/filepath"
)

func (e *Emulator) Modules() []*Module { return e.modules }

func (e *Emulator) MainModule() *Module { return e.main }

func (e *Emulator) VM() *dvm.VM { return e.vm }

func (e *Emulator) SetFoundClassFilter(names []string) {
	if len(names) == 0 {
		e.classFilter = nil
		e.classDeny = nil
		return
	}
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	e.classFilter = m
	e.classDeny = nil
}

func (e *Emulator) SetNotFoundClasses(names []string) {
	if len(names) == 0 {
		e.classDeny = nil
		return
	}
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	e.classDeny = m
}

func (e *Emulator) LoadDex(path string) (int, error) { return e.vm.LoadDexFile(path) }

func (e *Emulator) GuestExited() (bool, int) {
	if e == nil || e.kctx == nil {
		return false, 0
	}
	return e.kctx.Exited, e.kctx.ExitCode
}

func (e *Emulator) Engine() string { return e.engine }

func New(cfg Config) (*Emulator, error) {
	engine, err := emu.Resolve(cfg.Engine)
	if err != nil {
		return nil, fmt.Errorf("backend: %w", err)
	}
	be, err := emu.NewNamed(engine)
	if err != nil {
		return nil, fmt.Errorf("backend(%s): %w", engine, err)
	}
	pid := cfg.Pid
	if pid == 0 {
		pid = defaultPid
	}
	e := &Emulator{
		cfg:         cfg,
		engine:      engine,
		be:          be,
		mem:         memory.NewSpace(),
		vm:          dvm.NewVM(),
		fs:          vfs.New(cfg.AssetRoot, pid, cfg.PPid, cfg.ProcessName),
		syms:        map[string]uint64{},
		nextBase:    moduleBase,
		nextStub:    stubBase,
		stubs:       map[uint64]string{},
		stubHits:    map[string]int{},
		hostByName:  map[string]hostFn{},
		hostImpl:    map[uint64]hostFn{},
		replaced:    map[uint64]hostFn{},
		jniDispatch: map[uint64]int{},
		classRefs:   map[string]dvm.Ref{},
		natives:     map[string]uint64{},
		methods:     map[dvm.Ref]*methodRef{},
		fields:      map[dvm.Ref]*fieldRef{},
		arrayPins:   map[uint64]dvm.Ref{},
	}
	if cfg.RandomizeLoadBase {
		seed := cfg.LoadBaseSeed
		if seed == 0 {
			seed = 0x514b554e49444247
		}
		e.loadRand = rand.New(rand.NewSource(seed))
	}
	if cfg.FileResolver != nil {
		e.fs.SetFallback(cfg.FileResolver)
	}
	e.fs.SetReadDir(func(guest string) ([]vfs.DirEntry, bool, error) {
		if e.cfg.DirResolver == nil {
			return nil, false, nil
		}
		entries, ok, err := e.cfg.DirResolver(guest)
		if !ok || err != nil {
			return nil, ok, err
		}
		out := make([]vfs.DirEntry, len(entries))
		for i, entry := range entries {
			out[i] = vfs.DirEntry{Name: entry.Name, Dir: entry.Dir}
		}
		return out, true, nil
	})
	e.classMeta = e.vm.ResolveClass("java/lang/Class")
	if cfg.JNI != nil {
		e.vm.SetJni(cfg.JNI)
	} else {
		e.vm.SetJni(dvm.AbstractJni{})
	}
	if cfg.DexPath != "" {
		nc, derr := e.vm.LoadDexFile(cfg.DexPath)
		if derr != nil {
			return nil, fmt.Errorf("load dex: %w", derr)
		}
		if cfg.Verbose {
			fmt.Printf("[dex] %s -> %d classes\n", cfg.DexPath, nc)
		}
	}
	e.fs.SetMapsGenerator(e.ProcMaps)
	if err := registerHostFns(e); err != nil {
		_ = be.Close()
		return nil, err
	}
	e.errno = e.Alloc(4, emu.ProtRead|emu.ProtWrite)
	ppid := cfg.PPid
	if ppid <= 0 {
		ppid = defaultPPid
	}
	e.kctx = &kernel.Context{B: be, Mem: e.mem, VFS: e.fs, Pid: pid, PPid: ppid, Verbose: cfg.Verbose, Epoch: cfg.Epoch, ErrnoAddr: e.errno, UID: cfg.UID, RandomSource: e.randomSource()}
	e.kctx.CurrentTID = e.currentThreadID
	// Record the main thread as the running thread from the start. Guest work is
	// charged to the thread that performed it, and the only other place that
	// information is supplied is a fiber switch, so without this the main
	// thread's execution would be billed to no thread at all.
	//
	// This must use the same thread id guest syscalls observe, not the raw
	// configured pid: an unset pid is 0 here, which is not a thread the guest can
	// name, so the work would be filed under a bogus id and every real thread's
	// CLOCK_THREAD_CPUTIME_ID would read back as zero.
	e.kctx.SyncGuestWork(e.currentThreadID(), e.currentThreadID())
	e.kctx.ThreadExists = e.guestThreadExists
	e.kctx.CloneThread = e.cloneThread
	e.kctx.PollWait = e.parkPoll
	e.kctx.PipeReadWait = e.parkPipeRead
	e.kctx.SignalWait = e.parkSignalWait
	e.kctx.TraceContext = func(pc, lr uint64) string {
		thread := "main"
		if e.curFiber != nil {
			thread = fmt.Sprintf("fiber%d", e.curFiber.id)
		}
		return fmt.Sprintf(" thread=%s tid=%d pcsym=%q lrsym=%q", thread, e.currentThreadID(), e.NearestSym(pc), e.NearestSym(lr))
	}

	// Reserve fixed regions.
	if err := be.MemMap(stubBase, stubSize, emu.ProtAll); err != nil {
		return nil, fmt.Errorf("map stubs: %w", err)
	}
	if err := be.MemMap(stackBase, stackSize, emu.ProtRead|emu.ProtWrite); err != nil {
		return nil, fmt.Errorf("map stack: %w", err)
	}
	if err := be.MemMap(tlsBase, tlsSize, emu.ProtRead|emu.ProtWrite); err != nil {
		return nil, fmt.Errorf("map tls: %w", err)
	}
	for _, r := range []memory.Region{
		{Addr: stubBase, Size: stubSize, Prot: emu.ProtAll, Desc: "[stubs]"},
		{Addr: stackBase, Size: stackSize, Prot: emu.ProtRead | emu.ProtWrite, Desc: "[stack]"},
		{Addr: tlsBase, Size: tlsSize, Prot: emu.ProtRead | emu.ProtWrite, Desc: "[tls]"},
	} {
		if err := e.mem.Map(r.Addr, r.Size, r.Prot, r.Desc); err != nil {
			return nil, fmt.Errorf("track fixed mapping %s: %w", r.Desc, err)
		}
	}
	// SP near top of stack (16-aligned).
	_ = be.RegWrite(emu.RegSP, stackBase+stackSize-0x200)

	// bionic TLS: TPIDR_EL0 -> slot array; slot[TLS_SLOT_THREAD_ID] -> a mapped
	// pthread_internal_t (zeroed). Without this, libc reads a NULL thread ptr
	// and faults writing thread-local fields. The struct lives inside the TLS
	// region so its fields are always mapped.
	const (
		tlsSlotSelf     = 0 // __get_tls()[0] = tls base
		tlsSlotThreadID = 1 // -> pthread_internal_t*
		pthreadStruct   = tlsBase + 0x1000
	)
	_ = be.RegWrite(emu.RegTPIDR_EL0, tlsBase)
	_ = putU64(be, tlsBase+tlsSlotSelf*8, tlsBase)
	_ = putU64(be, tlsBase+tlsSlotThreadID*8, pthreadStruct)

	// Route SVC: distinguish import-stub calls (by PC) from real syscalls.
	if _, err := be.HookInterrupt(e.onInterrupt); err != nil {
		return nil, err
	}
	// Diagnose unmapped/protected accesses during bring-up.
	if _, err := be.HookMemInvalid(func(b emu.Backend, typ int, addr uint64, size int, val int64) bool {
		pc, _ := b.RegRead(emu.RegPC)
		if e.cfg.Verbose {
			fmt.Printf("[mem] INVALID access type=%d addr=0x%x size=%d value=0x%x pc=0x%x (%s)\n",
				typ, addr, size, uint64(val), pc, e.NearestSym(pc))
		}
		return false // do not auto-recover; surface the error
	}); err != nil {
		return nil, err
	}

	if err := e.boot(); err != nil {
		_ = be.Close()
		return nil, err
	}
	return e, nil
}

func (e *Emulator) mainYieldThreadSlices() int {
	if e == nil || e.cfg.MainYieldThreadSlices <= 0 {
		return defaultMainYieldThreadSlices
	}
	return e.cfg.MainYieldThreadSlices
}

func (e *Emulator) boot() error {
	lib := e.cfg.AssetRoot + "/android/sdk23/lib64/"
	for _, l := range []string{"libc.so", "libm.so", "libdl.so"} {
		if _, err := e.LoadModule(lib+l, l); err != nil {
			return fmt.Errorf("load %s: %w", l, err)
		}
	}
	if e.cfg.SOPath == "" {
		return nil // bionic only; caller will LoadLibrary explicitly
	}
	m, err := e.LoadLibrary(e.cfg.SOPath)
	if err != nil {
		return err
	}
	e.main = m
	return nil
}

func (e *Emulator) LoadLibrary(path string) (*Module, error) {
	m, err := e.LoadModule(path, filepath.Base(path))
	if err != nil {
		return nil, err
	}
	if err := e.RunInit(m); err != nil {
		return nil, err
	}
	if jni, ok := e.Sym("JNI_OnLoad"); ok {
		if _, err := e.CallFunc(jni, e.JavaVM(), 0); err != nil {
			return nil, fmt.Errorf("JNI_OnLoad: %w", err)
		}
		if exited, code := e.GuestExited(); exited {
			return nil, fmt.Errorf("guest exit_group(%d) during JNI_OnLoad", code)
		}
	}
	return m, nil
}

func (e *Emulator) LoadModule(path, name string) (*Module, error) {
	img, err := loader.Parse(path)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", name, err)
	}
	base := e.nextBase
	span := (img.LoadSpan + 0xfff) &^ 0xfff
	if e.loadRand != nil {
		base = pageUp(base + 0x00ffffff + uint64(e.loadRand.Intn(0x00ffffff)))
	}
	e.nextBase = base + span + 0x100000 // gap between modules

	if err := img.Apply(e.be, base, e.resolveSymbol); err != nil {
		return nil, fmt.Errorf("link %s: %w", name, err)
	}
	for _, seg := range img.Segments {
		va := base + pageDown(seg.Vaddr)
		sz := pageUp(seg.Vaddr+seg.MemSz) - pageDown(seg.Vaddr)
		if err := e.mem.Map(va, sz, protOfELF(seg.Flags), name); err != nil {
			return nil, fmt.Errorf("record module %s segment @0x%x: %w", name, va, err)
		}
	}
	for n, off := range img.Exports {
		if _, exists := e.syms[n]; !exists {
			e.syms[n] = base + off
		}
	}
	m := &Module{Name: name, Base: base, Img: img}
	if e.cfg.ModuleGuestPath != nil {
		m.GuestPath = e.cfg.ModuleGuestPath(name)
	}
	// A host-loaded ELF may have no guest-visible file. Only bind identity
	// through the explicitly configured guest path; never infer it from path.
	// Failure leaves the existing loader-only (inode zero) representation.
	m.fileIdentity, _ = e.kctx.RegisterFileIdentity(m.GuestPath)
	e.modules = append(e.modules, m)
	if e.cfg.Verbose {
		fmt.Printf("[load] %-20s base=0x%x span=0x%x exports=%d\n", name, base, span, len(img.Exports))
	}
	return m, nil
}

func (e *Emulator) resolveSymbol(name string) (uint64, bool) {
	if name == "dl_iterate_phdr" {
		return e.makePHDRBridge(), true
	}
	if fn, ok := e.hostByName[name]; ok { // Go override for libc funcs needing init
		a := e.makeStub("host:" + name)
		e.hostImpl[a] = fn
		return a, true
	}
	if a, ok := e.syms[name]; ok {
		return a, true
	}
	return e.makeStub(name), true
}

func (e *Emulator) makeStub(name string) uint64 {
	a := e.nextStub
	e.nextStub += 8
	_ = e.be.MemWrite(a, []byte{0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6})
	e.stubs[a] = name
	return a
}

func (e *Emulator) SetupJNI() uint64 {
	const envSlots = 256 // > 232 JNINativeInterface entries
	envTable := e.Alloc(envSlots*8, emu.ProtRead|emu.ProtWrite)
	for _, i := range supportedJNISlots() {
		if i < 0 || i >= envSlots {
			continue
		}
		stub := e.makeStub(fmt.Sprintf("JNIEnv[%d]", i))
		e.jniDispatch[stub] = i // dispatched in onInterrupt -> handleJNI
		_ = putU64(e.be, envTable+uint64(i)*8, stub)
	}
	envPtr := e.Alloc(8, emu.ProtRead|emu.ProtWrite)
	_ = putU64(e.be, envPtr, envTable)
	e.jniEnv = envPtr

	const vmSlots = 16 // JNIInvokeInterface
	vmTable := e.Alloc(vmSlots*8, emu.ProtRead|emu.ProtWrite)
	e.getEnvStub = e.makeStub("JavaVM!GetEnv")
	_ = putU64(e.be, vmTable+6*8, e.getEnvStub) // GetEnv
	_ = putU64(e.be, vmTable+4*8, e.getEnvStub) // AttachCurrentThread (also yields env)
	vmPtr := e.Alloc(8, emu.ProtRead|emu.ProtWrite)
	_ = putU64(e.be, vmPtr, vmTable)
	e.javaVM = vmPtr
	return vmPtr
}

func (e *Emulator) JavaVM() uint64 {
	if e.javaVM == 0 {
		e.SetupJNI()
	}
	return e.javaVM
}

func (e *Emulator) JNIEnv() uint64 {
	if e.jniEnv == 0 {
		e.SetupJNI()
	}
	return e.jniEnv
}

func (e *Emulator) Sym(name string) (uint64, bool) { a, ok := e.syms[name]; return a, ok }

func (e *Emulator) onInterrupt(b emu.Backend, intno uint32) {
	pc, _ := b.RegRead(emu.RegPC)
	svc := pc - 4            // unicorn advances PC past the svc
	if svc == e.getEnvStub { // JavaVM->GetEnv(vm, void** env, version)
		envpp, _ := b.RegRead(emu.RegX1)
		_ = putU64(b, envpp, e.jniEnv)
		_ = b.RegWrite(emu.RegX0, 0) // JNI_OK
		return
	}
	if fn, ok := e.replaced[svc]; ok { // user Replace()d function
		fn(e, b)
		return
	}
	if idx, ok := e.jniDispatch[svc]; ok { // JNIEnv->function(...)
		e.handleJNI(idx, b)
		return
	}
	if fn, ok := e.hostImpl[svc]; ok { // Go-implemented libc function
		fn(e, b)
		return
	}
	if name, ok := e.stubs[svc]; ok {
		e.stubHits[name]++
		if e.cfg.Verbose {
			fmt.Printf("[stub] %s() -> 0\n", name)
		}
		_ = b.RegWrite(emu.RegX0, 0) // optimistic default
		return
	}
	// Scheduler hooks (futex / nanosleep) drive cooperative switching — futex
	// WAKE wakes parked fibers regardless of caller; WAIT/sleep yield a fiber.
	num, _ := b.RegRead(emu.RegX8)
	if num == 139 {
		e.returnGuestSignal(b)
		return
	}
	e.ensureSignalDelivery()
	if e.handleSchedSyscall(b, num) {
		return
	}
	e.scCount++
	if e.scCount > 200000 {
		if e.cfg.Verbose {
			fmt.Println("[guard] runaway syscalls - stopping emulation")
		}
		_ = b.Stop()
		return
	}
	e.kctx.Dispatch()
	e.deliverPendingSignal()
	e.afterKernelSyscallYield(b, num)
	// Preempt the running fiber after a serviced syscall (a clean instruction
	// boundary, so its full context snapshots correctly) when its slice is spent.
	if e.threadCap > 0 {
		e.threadOps++
		if e.threadOps > e.threadCap {
			e.yieldReason = yieldPreempt
			_ = b.Stop()
		}
	}
}

func (e *Emulator) CallFunc(addr uint64, args ...uint64) (result uint64, callErr error) {
	if e.mainExited {
		return 0, fmt.Errorf("guest main thread has exited")
	}
	// Only the outer main-thread call owns cleanup. Suspended fibers and
	// enclosing guest callbacks must retain their snapshots across nested calls.
	if e.curFiber == nil && e.phdrCallSnapshots == nil {
		e.phdrCallSnapshots = make(map[uint64]uint64)
		defer func() {
			if e.kctx != nil {
				e.kctx.ReleaseSignalFrame(e.currentThreadID())
			}
			if callErr != nil {
				for ptr, size := range e.phdrCallSnapshots {
					e.releasePHDRSnapshot(e.be, ptr, size)
				}
			}
			e.phdrCallSnapshots = nil
		}()
	}
	regs := []emu.Reg{emu.RegX0, emu.RegX1, emu.RegX2, emu.RegX3, emu.RegX4, emu.RegX5, emu.RegX6, emu.RegX7}
	if len(args) > len(regs) {
		return 0, fmt.Errorf("CallFunc: >8 args not supported")
	}
	for i, a := range args {
		if err := e.be.RegWrite(regs[i], a); err != nil {
			return 0, err
		}
	}
	if err := e.be.RegWrite(emu.RegLR, sentinel); err != nil {
		return 0, err
	}
	e.scCount = 0
	start := addr
	for {
		e.mainYield = false
		_ = e.be.RegWrite(emu.RegPC, start)
		e.deliverPendingSignal()
		start, _ = e.be.RegRead(emu.RegPC)
		if err := e.be.Start(start, sentinel); err != nil {
			return 0, fmt.Errorf("emu_start @0x%x: %w", start, err)
		}
		if e.mainExited {
			return 0, fmt.Errorf("guest main thread has exited")
		}
		pc, _ := e.be.RegRead(emu.RegPC)
		if e.mainJoin != nil {
			if err := e.driveMainJoin(); err != nil {
				return 0, err
			}
			start = pc
			continue
		}
		if e.mainPoll != nil {
			if err := e.driveMainPoll(); err != nil { return 0, err }
			start = pc
			continue
		}
		if pc == sentinel || !e.mainYield {
			break
		}
		if _, err := e.RunThreadSlices(e.mainYieldThreadSlices()); err != nil {
			return 0, err
		}
		start = pc
	}
	return e.be.RegRead(emu.RegX0)
}

func (e *Emulator) CallSymbol(name string, args ...uint64) (uint64, error) {
	addr, ok := e.Sym(name)
	if !ok {
		return 0, fmt.Errorf("symbol %q not found", name)
	}
	return e.CallFunc(addr, args...)
}

func (e *Emulator) CallOffset(m *Module, offset uint64, args ...uint64) (uint64, error) {
	if m == nil {
		m = e.main
	}
	if m == nil {
		return 0, fmt.Errorf("CallOffset: no module (set Config.SOPath or pass a module)")
	}
	return e.CallFunc(m.Base+offset, args...)
}
