package emulator

import (
	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"github.com/sisi0318/gonidbg/internal/loader"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
	"io"
	"math/rand"
)

type Config struct {
	// AssetRoot is the directory containing android/sdk23/... (bionic libs +
	// synthetic /proc, properties, tzdata). Empty = auto-locate (see Locate).
	AssetRoot string
	// SOPath is an optional "main" shared object to load+init at boot (its
	// DT_INIT/init_array run, and JNI_OnLoad if exported). Empty = boot bionic
	// only; load libraries yourself with LoadLibrary.
	SOPath string
	// ModuleGuestPath maps a module basename to its Android path before init.
	// Empty results retain basename-only dladdr behavior.
	ModuleGuestPath func(name string) string
	// JNI is the Java callback handler the guest's JNIEnv calls dispatch to.
	// nil = dvm.AbstractJni{} (everything returns null/0). Implement dvm.Jni (or
	// embed dvm.AbstractJni and override a few methods) to model the Java side.
	JNI dvm.Jni
	// DexPath optionally loads a classes.dex at boot so FindClass/GetMethodID/
	// GetFieldID resolve against real class/method/field metadata (signatures,
	// superclasses) instead of being synthesized. Metadata only — no bytecode.
	DexPath string
	// ProcessName is the emulated process name reported via /proc/self/* etc.
	ProcessName string
	// Pid reported to the guest (getpid/gettid/...). 0 = a default.
	Pid int
	// PPid reported to the guest (getppid, /proc/self/status). 0 = a default.
	PPid int
	// RandomSeed pins the per-emulator random stream when nonempty. Empty uses
	// cryptographically secure host entropy. Seeded output is for reproducibility.
	RandomSeed           string
	UID                  int32
	ResolveRandomDevices bool
	Trace                func(source string, event string, fields map[string]any)
	DirResolver          func(path string) ([]DirEntry, bool, error)
	// Engine selects a compiled CPU backend: "unicorn", "dynarmic", "hypervisor",
	// "kvm" (Linux ARM64), or "" (auto /
	// $GONIDBG_ENGINE / first compiled in).
	Engine string
	// PropertyProvider, if set, answers the loaded .so's __system_property_get(key)
	// calls: return (value, true) to supply a value, or ("", false) for "unset".
	PropertyProvider func(key string) (string, bool)
	// FileResolver, if set, is consulted for guest file opens the built-in VFS
	// can't satisfy: return (content, true, nil) to supply a file, (nil, true,
	// err) to force an error (e.g. a missing/denied path), or (nil, false, nil)
	// to fall through to the default "no such file". Mirrors unidbg's IOResolver.
	FileResolver func(path string) ([]byte, bool, error)
	// Verbose logs each syscall / JNI call / unresolved import.
	Verbose bool
	// Epoch, if non-zero, pins the guest clock (gettimeofday/clock_gettime) to this
	// fixed Unix time (seconds) instead of the host clock — for deterministic,
	// reproducible runs (e.g. reverse-engineering a time-dependent signature).
	Epoch int64
	// RandomizeLoadBase mirrors KQUnidbg's AndroidElfLoader load_base offset.
	RandomizeLoadBase bool
	LoadBaseSeed      int64
	// MainYieldThreadSlices controls how many queued guest fiber slices run when
	// the main thread yields after pthread/futex activity. 0 = default.
	MainYieldThreadSlices int
}

const defaultPid = 20019

const defaultPPid = 2032

const defaultMainYieldThreadSlices = 5

const (
	moduleBase = 0x12000000 // modules loaded from here, upward
	stubBase   = 0x60000000 // svc trampolines for unresolved imports
	stubSize   = 0x00100000
	stackBase  = 0xC0000000 // 8 MiB stack
	stackSize  = 0x00800000
	tlsBase    = 0xD0000000 // thread-local storage block
	tlsSize    = 0x00010000
	sentinel   = 0xFFFFFF00 // LR for top-level calls; emu stops when PC hits it
)

type Module struct {
	Name string
	Base uint64
	Img  *loader.Image
	// Guest path is optional; never derive it from the host Image.Path.
	GuestPath string
	// fileIdentity retains the inode resolved at load time, not a path lookup.
	fileIdentity *kernel.FileIdentity
	dlStrings    map[string]uint64
}

type DirEntry struct {
	Name string
	Dir  bool
}

type Emulator struct {
	cfg    Config
	engine string // resolved CPU engine name
	be     emu.Backend
	mem    *memory.Space
	vm     *dvm.VM
	fs     *vfs.VFS
	kctx   *kernel.Context
	errno  uint64
	random io.Reader // shared by auxv and all guest random reads

	modules           []*Module
	main              *Module           // the Config.SOPath module, if any
	syms              map[string]uint64 // global export table
	nextBase          uint64
	nextStub          uint64
	stubs             map[uint64]string // svc addr -> import/JNI name
	stubHits          map[string]int
	scCount           int               // syscalls in current CallFunc (runaway guard)
	phdrCallSnapshots map[uint64]uint64 // main-thread snapshots owned by the active top-level CallFunc

	jniEnv        uint64         // guest JNIEnv* (points to a stub function table)
	javaVM        uint64         // guest JavaVM*
	getEnvStub    uint64         // JavaVM->GetEnv svc stub (special-cased)
	jniDispatch   map[uint64]int // JNIEnv stub addr -> JNINativeInterface index
	classRefs     map[string]dvm.Ref
	classMeta     *dvm.Class              // java/lang/Class
	natives       map[string]uint64       // "class.name+sig" -> registered native fn ptr
	methods       map[dvm.Ref]*methodRef  // jmethodID -> (class, method)
	fields        map[dvm.Ref]*fieldRef   // jfieldID -> (class, field)
	classFilter   map[string]bool         // FindClass allow-set (nil = allow all)
	classDeny     map[string]bool         // FindClass deny-set (nil = allow all)
	arrayPins     map[uint64]dvm.Ref      // GetByteArrayElements ptr -> array ref (copy-back)
	stringUTFPins map[uint64]stringUTFPin // GetStringUTFChars ptr -> retained string and mapping

	hostByName map[string]hostFn // libc funcs we implement in Go (override bionic)
	hostImpl   map[uint64]hostFn // svc addr -> host impl
	replaced   map[uint64]hostFn // user Replace()d functions (svc addr -> Go impl)
	atRandom   uint64            // guest ptr to 16 "random" bytes (AT_RANDOM)
	auxv       map[uint64]uint64 // Linux auxiliary vector values

	// cooperative scheduler state (see scheduler.go)
	fibers            []*fiber // pthread_create'd threads
	curFiber          *fiber   // fiber currently in a slice (nil = main thread)
	nextFiberID       int
	threadCap         int    // per-slice syscall budget for the running fiber (0 = main)
	threadOps         int    // syscalls serviced in the current slice
	yieldReason       int    // why the current slice stopped (yield*)
	yieldAddr         uint64 // futex uaddr the fiber parked on
	mainYield         bool   // top-level CallFunc should pause and run fibers
	mainExited        bool
	mainPoll          *pendingPoll
	mainJoin          *threadJoin
	mainClearChildTID uint64
	loadRand          *rand.Rand
}

type hostFn func(e *Emulator, b emu.Backend)
