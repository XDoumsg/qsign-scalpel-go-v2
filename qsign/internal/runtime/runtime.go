package runtime

import (
	cryptoRand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/emulator"

	"qsign/internal/channel"
	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/febound"
	qjni "qsign/internal/jni"
	"qsign/internal/profile"
	"qsign/internal/qq"
	"qsign/internal/sign"
	"qsign/internal/tracejson"
)

type GlobalStore struct {
	mu     sync.RWMutex
	values map[string]any
}

func NewGlobalStore() *GlobalStore {
	return &GlobalStore{values: make(map[string]any)}
}

func (s *GlobalStore) Get(key string) (any, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	value, ok := s.values[key]
	return value, ok
}

func (s *GlobalStore) Set(key string, value any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[key] = value
}

func (s *GlobalStore) Packets() []channel.SsoPacket {
	value, ok := s.Get("PACKET")
	if !ok {
		return nil
	}
	packets, _ := value.([]channel.SsoPacket)
	return packets
}

func (s *GlobalStore) ClearPackets() {
	s.Set("PACKET", []channel.SsoPacket{})
}

func (s *GlobalStore) SetPackets(packets []channel.SsoPacket) {
	out := make([]channel.SsoPacket, len(packets))
	copy(out, packets)
	s.Set("PACKET", out)
}

func (s *GlobalStore) Snapshot() map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]any, len(s.values))
	for k, v := range s.values {
		out[k] = v
	}
	return out
}

func (s *GlobalStore) AddPacket(packet channel.SsoPacket) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value, _ := s.values["PACKET"].([]channel.SsoPacket)
	s.values["PACKET"] = append(value, packet)
}

type QSecRuntime struct {
	Emu     *emulator.Emulator
	VM      *dvm.VM
	Env     env.Data
	Global  *GlobalStore
	Module  *emulator.Module
	objects map[string]dvm.Ref
	verbose bool
	urandom *atomic.Bool
	trace   *tracejson.Sink
	slices  threadSlices
}

type RandomRead struct {
	Path   string `json:"path"`
	Size   int    `json:"size"`
	Seed   string `json:"seed"`
	Pinned bool   `json:"pinned"`
	Offset uint64 `json:"offset"`
	SHA256 string `json:"sha256"`
	Prefix string `json:"prefix"`
}

func NewSkeleton(envData env.Data) *QSecRuntime {
	global := NewGlobalStore()
	global.Set("PACKET", []channel.SsoPacket{})
	global.Set("qimei36", strings.ToLower(envData.Qimei36))
	global.Set("guid", strings.ToLower(envData.GUID))
	global.Set("uin", fmt.Sprintf("%d", envData.UIN))
	return &QSecRuntime{
		Env:     envData,
		Global:  global,
		objects: map[string]dvm.Ref{},
	}
}

type Options struct {
	RepoRoot   string
	Config     *config.Config
	Protocol   config.Protocol
	Env        env.Data
	Engine     string
	Verbose    bool
	JNI        dvm.Jni
	AssetRoot  string
	Epoch      int64
	RandomSeed string
	UID        int32
	PID        int
	PPID       int
	InitSlices int
	PreSlices  int
	PostSlices int
	Trace      *tracejson.Sink
}

const (
	defaultInitThreadSlices     = 10
	defaultPreSignThreadSlices  = 0
	defaultPostSignThreadSlices = 0
)

type threadSlices struct {
	init int
	pre  int
	post int
}

func normalizeThreadSlices(value int, fallback int) int {
	if value < 0 {
		return fallback
	}
	if value == 0 {
		return fallback
	}
	return value
}

func (r *QSecRuntime) threadSlices(which func(threadSlices) int) int {
	if r == nil {
		return 0
	}
	return which(r.slices)
}

func initThreadSlices(s threadSlices) int     { return s.init }
func preSignThreadSlices(s threadSlices) int  { return s.pre }
func postSignThreadSlices(s threadSlices) int { return s.post }

func New(opts Options) (*QSecRuntime, error) {
	if opts.Config == nil {
		return nil, fmt.Errorf("runtime config is required")
	}
	if opts.RepoRoot == "" {
		opts.RepoRoot = ".."
	}
	if opts.Protocol.Path == "" {
		return nil, fmt.Errorf("protocol path is required")
	}
	if opts.Env.Protocol.Path == "" {
		opts.Env.Protocol = opts.Protocol
	}
	if opts.AssetRoot == "" {
		opts.AssetRoot = filepath.Join(opts.RepoRoot, "gonidbg", "assets")
	}
	global := NewGlobalStore()
	seedGlobal(global, opts.Env)
	runtimeUID := opts.UID
	if runtimeUID <= 0 {
		runtimeUID = profile.RuntimeUID(opts.Epoch, 0)
	}
	global.Set("uid", fmt.Sprintf("%d", runtimeUID))
	randomTracker := func(read RandomRead) {
		value, _ := global.Get("RandomReads")
		reads, _ := value.([]RandomRead)
		global.Set("RandomReads", append(reads, read))
		if opts.Trace != nil {
			opts.Trace.Emit("Random", "read", map[string]any{
				"path":      read.Path,
				"size":      read.Size,
				"offset":    read.Offset,
				"seed":      read.Seed,
				"pinned":    read.Pinned,
				"prefixHex": read.Prefix,
				"sha256":    read.SHA256,
			})
		}
	}
	var startupRandomAllowed atomic.Bool
	startupRandomAllowed.Store(true)
	if opts.JNI == nil {
		opts.JNI = qjni.NewQSecJni(qjni.NewDefaultRegistry(), newQSecJniState(opts, global, &startupRandomAllowed))
	}

	emu, err := emulator.New(emulator.Config{
		AssetRoot:             opts.AssetRoot,
		Engine:                opts.Engine,
		JNI:                   opts.JNI,
		ProcessName:           opts.Env.PackageName(),
		Pid:                   opts.PID,
		PPid:                  opts.PPID,
		Verbose:               opts.Verbose,
		Epoch:                 opts.Epoch,
		RandomSeed:            opts.RandomSeed,
		UID:                   runtimeUID,
		RandomizeLoadBase:     true,
		ResolveRandomDevices:  true,
		MainYieldThreadSlices: 5,
		Trace: func(source string, event string, fields map[string]any) {
			if opts.Trace != nil {
				opts.Trace.Emit(source, event, fields)
			}
		},
		FileResolver: FileResolver(FileResolverOptions{
			Env:             opts.Env,
			RandomSeed:      opts.RandomSeed,
			RepoRoot:        opts.RepoRoot,
			Config:          opts.Config,
			Protocol:        opts.Protocol,
			AllowUrandom:    startupRandomAllowed.Load,
			UrandomErrno:    2,
			UrandomErrPath:  "/dev/urandom",
			UrandomFallback: false,
			Trace:           opts.Trace,
		}, randomTracker),
		DirResolver:      DirResolver(opts.Env, opts.PID),
		PropertyProvider: PropertyProvider(opts.Env),
	})
	if err != nil {
		return nil, err
	}
	applyClassLookupStrategy(emu, opts.Env.PackageName())
	kRoot := filepath.Join(opts.RepoRoot)
	rt := &QSecRuntime{
		Emu:     emu,
		VM:      emu.VM(),
		Env:     opts.Env,
		Global:  global,
		objects: map[string]dvm.Ref{},
		verbose: opts.Verbose,
		urandom: &startupRandomAllowed,
		trace:   opts.Trace,
		slices: threadSlices{
			init: normalizeThreadSlices(opts.InitSlices, defaultInitThreadSlices),
			pre:  normalizeThreadSlices(opts.PreSlices, defaultPreSignThreadSlices),
			post: normalizeThreadSlices(opts.PostSlices, defaultPostSignThreadSlices),
		},
	}
	rt.Global.Set("FEBound", opts.Config.LibraryPath(kRoot, opts.Protocol))
	rt.installHooks()
	if err := loadOptionalPoxy(emu, opts.Config.PoxyLibraryPath(kRoot, opts.Protocol)); err != nil {
		_ = emu.Close()
		return nil, err
	}
	module, err := emu.LoadLibrary(opts.Config.LibraryPath(kRoot, opts.Protocol))
	if err != nil {
		_ = emu.Close()
		return nil, err
	}
	rt.Module = module
	rt.emitModuleTrace()
	rt.installTrampolineTrace()
	rt.installDetectionNativeTrace()
	rt.installDetectionBufferTrace()
	rt.installMemWatchTrace()

	return rt, nil
}

func newQSecJniState(opts Options, global *GlobalStore, startupRandomAllowed *atomic.Bool) *qjni.State {
	runtimeUID := opts.UID
	if runtimeUID <= 0 {
		runtimeUID = profile.RuntimeUID(opts.Epoch, 0)
	}
	transform := feboundTransform(opts)
	return &qjni.State{
		UIN:        fmt.Sprintf("%d", opts.Env.UIN),
		AndroidID:  opts.Env.AndroidID,
		GUID:       opts.Env.GUID,
		Qimei36:    opts.Env.Qimei36,
		Qua:        opts.Env.Qua(),
		Version:    opts.Env.Version(),
		Code:       opts.Env.Code(),
		Package:    opts.Env.PackageName(),
		UID:        runtimeUID,
		RepoRoot:   opts.RepoRoot,
		Config:     opts.Config,
		EpochMS:    opts.Epoch * 1000,
		RandomSeed: opts.RandomSeed,
		Verbose:    opts.Verbose,
		Call: func() string {
			value, _ := global.Get("call")
			call, _ := value.(string)
			return call
		},
		Transform: transform,
		AddPacket: func(cmd string, dataHex string, callbackID int64) {
			global.AddPacket(channel.SsoPacket{
				Cmd:        cmd,
				DataHex:    dataHex,
				CallbackID: callbackID,
			})
		},
		SetGlobal: func(key string, value any) {
			global.Set(key, value)
		},
		GetGlobal: func(key string) (any, bool) {
			return global.Get(key)
		},
		OnObjectReturn: func(signature string, obj *dvm.Object) {
			if signature != "android/content/Context->getPackageResourcePath()Ljava/lang/String;" {
				return
			}
			if obj == nil || fmt.Sprint(obj.Value) != profile.APKPath(opts.Env.PackageName()) {
				return
			}
			if opts.Trace != nil {
				opts.Trace.Emit("Runtime", "packageResourcePath", map[string]any{
					"trigger": signature,
					"path":    obj.Value,
				})
			}
			_ = startupRandomAllowed
		},
		Trace: opts.Trace,
	}
}

func (r *QSecRuntime) BlockUrandom() {
	if r != nil && r.urandom != nil {
		r.urandom.Store(false)
	}
}

func (r *QSecRuntime) emitModuleTrace() {
	if r == nil || r.Emu == nil || r.trace == nil {
		return
	}
	for _, module := range r.Emu.Modules() {
		if module == nil || module.Img == nil {
			continue
		}
		r.trace.Emit("Module", "load", map[string]any{
			"name":     module.Name,
			"base":     fmt.Sprintf("0x%x", module.Base),
			"loadSpan": fmt.Sprintf("0x%x", module.Img.LoadSpan),
		})
	}
}

func (r *QSecRuntime) installTrampolineTrace() {
	if r == nil || r.Emu == nil || r.Module == nil || r.trace == nil || os.Getenv("QSIGN_TRACE_TRAMPOLINE") != "1" {
		return
	}
	const trampolineOffset = 0x9f82a4
	addr := r.Module.Base + trampolineOffset
	_, _ = r.Emu.HookAddr(addr, func(h *emulator.Hook) {
		target := h.Reg(9)
		fields := map[string]any{
			"pc":     fmt.Sprintf("0x%x", addr),
			"offset": fmt.Sprintf("0x%x", trampolineOffset),
			"target": fmt.Sprintf("0x%x", target),
			"symbol": h.Emu().NearestSym(target),
			"x0":     fmt.Sprintf("0x%x", h.Arg(0)),
			"x1":     fmt.Sprintf("0x%x", h.Arg(1)),
			"x2":     fmt.Sprintf("0x%x", h.Arg(2)),
			"x3":     fmt.Sprintf("0x%x", h.Arg(3)),
			"x4":     fmt.Sprintf("0x%x", h.Arg(4)),
			"x5":     fmt.Sprintf("0x%x", h.Arg(5)),
			"x6":     fmt.Sprintf("0x%x", h.Arg(6)),
			"x7":     fmt.Sprintf("0x%x", h.Arg(7)),
		}
		if s, err := h.Emu().ReadCString(h.Arg(0)); err == nil && len(s) > 0 && len(s) < 256 {
			fields["x0String"] = s
		}
		if data, err := h.Emu().ReadBytes(h.Arg(2), 32); err == nil {
			fields["x2Prefix"] = hex.EncodeToString(data)
		}
		r.trace.Emit("Native", "trampoline", fields)
	})
}

func (r *QSecRuntime) installDetectionNativeTrace() {
	if r == nil || r.Emu == nil || r.Module == nil || r.trace == nil || os.Getenv("QSIGN_TRACE_DETECTION_NATIVE") != "1" {
		return
	}
	base := r.Module.Base
	const (
		hashBuildOffset     = 0x9b605c
		trampolineRetOffset = 0x9f82a8
		memcpyWrapOffset    = 0x9af108
	)
	type pendingCall struct {
		name string
		arg0 uint64
		arg1 uint64
		out  uint64
		size uint64
	}
	var stack []pendingCall
	readHex := func(addr, size uint64) string {
		if addr == 0 || size == 0 {
			return ""
		}
		if size > 0x100 {
			size = 0x100
		}
		data, err := r.Emu.ReadBytes(addr, size)
		if err != nil {
			return ""
		}
		return hex.EncodeToString(data)
	}
	readString := func(addr uint64) string {
		if addr == 0 {
			return ""
		}
		s, err := r.Emu.ReadCString(addr)
		if err != nil || len(s) > 256 {
			return ""
		}
		return s
	}
	_, _ = r.Emu.HookAddr(base+hashBuildOffset, func(h *emulator.Hook) {
		call := pendingCall{
			name: "hashBuild",
			arg0: h.Arg(0),
			arg1: h.Arg(1),
			out:  h.Arg(2),
			size: h.Arg(3),
		}
		stack = append(stack, call)
		r.trace.Emit("DetectionNative", "enter", map[string]any{
			"offset":       fmt.Sprintf("0x%x", hashBuildOffset),
			"symbol":       h.Emu().NearestSym(base + hashBuildOffset),
			"x0":           fmt.Sprintf("0x%x", call.arg0),
			"x0String":     readString(call.arg0),
			"x1":           fmt.Sprintf("0x%x", call.arg1),
			"x2":           fmt.Sprintf("0x%x", call.out),
			"x2BeforeHex":  readHex(call.out, call.size),
			"x3Size":       fmt.Sprintf("0x%x", call.size),
			"x4":           fmt.Sprintf("0x%x", h.Arg(4)),
			"x4String":     readString(h.Arg(4)),
			"trampolineLR": fmt.Sprintf("0x%x", h.LR()),
		})
	})
	_, _ = r.Emu.HookAddr(base+trampolineRetOffset, func(h *emulator.Hook) {
		if len(stack) == 0 {
			return
		}
		call := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		r.trace.Emit("DetectionNative", "return", map[string]any{
			"name":        call.name,
			"offset":      fmt.Sprintf("0x%x", trampolineRetOffset),
			"out":         fmt.Sprintf("0x%x", call.out),
			"size":        fmt.Sprintf("0x%x", call.size),
			"outAfterHex": readHex(call.out, call.size),
			"x0Ret":       fmt.Sprintf("0x%x", h.Arg(0)),
		})
	})
	_, _ = r.Emu.HookAddr(base+memcpyWrapOffset, func(h *emulator.Hook) {
		r.trace.Emit("DetectionNative", "memcpyWrapperEnter", map[string]any{
			"offset":     fmt.Sprintf("0x%x", memcpyWrapOffset),
			"dest":       fmt.Sprintf("0x%x", h.Arg(0)),
			"src":        fmt.Sprintf("0x%x", h.Arg(1)),
			"size":       fmt.Sprintf("0x%x", h.Arg(2)),
			"srcHex":     readHex(h.Arg(1), h.Arg(2)),
			"parentLR":   fmt.Sprintf("0x%x", h.LR()),
			"parentSite": h.Emu().NearestSym(h.LR() - 4),
		})
	})
}

func (r *QSecRuntime) installDetectionBufferTrace() {
	if r == nil || r.Emu == nil || r.Module == nil || r.trace == nil || os.Getenv("QSIGN_TRACE_DETECTION_BUFFER") != "1" {
		return
	}
	const bufferAddr = 0x40156380
	const bufferSize = 0x220
	const hashBufferAddr = 0x40156500
	const hashBufferSize = 0x4c
	const writeHelperOffset = 0x9d6864
	var changes int
	maxChanges := 200
	if s := os.Getenv("QSIGN_TRACE_DETECTION_BUFFER_LIMIT"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			maxChanges = n
		}
	}
	read := func() []byte {
		data, err := r.Emu.ReadBytes(bufferAddr, bufferSize)
		if err != nil {
			return nil
		}
		return data
	}
	readHexAt := func(addr uint64, size uint64) string {
		if addr == 0 || size == 0 {
			return ""
		}
		if size > 0x40 {
			size = 0x40
		}
		data, err := r.Emu.ReadBytes(addr, size)
		if err != nil {
			return fmt.Sprintf("read-error:%v", err)
		}
		return hex.EncodeToString(data)
	}
	readPtr := func(addr uint64) string {
		if addr == 0 {
			return "0x0"
		}
		v, err := r.Emu.ReadU64(addr)
		if err != nil {
			return fmt.Sprintf("read-error:%v", err)
		}
		return fmt.Sprintf("0x%x", v)
	}
	if r.Module.Base != 0 {
		_, _ = r.Emu.HookAddr(r.Module.Base+writeHelperOffset, func(h *emulator.Hook) {
			lr := h.LR()
			r.trace.Emit("DetectionBuffer", "writeHelperEnter", map[string]any{
				"offset":     fmt.Sprintf("0x%x", writeHelperOffset),
				"pc":         fmt.Sprintf("0x%x", h.PC()),
				"lr":         fmt.Sprintf("0x%x", lr),
				"callerSite": h.Emu().NearestSym(lr - 4),
				"x0":         fmt.Sprintf("0x%x", h.Arg(0)),
				"x1":         fmt.Sprintf("0x%x", h.Arg(1)),
				"x2":         fmt.Sprintf("0x%x", h.Arg(2)),
				"x3":         fmt.Sprintf("0x%x", h.Arg(3)),
				"x4":         fmt.Sprintf("0x%x", h.Arg(4)),
				"x5":         fmt.Sprintf("0x%x", h.Arg(5)),
				"x6":         fmt.Sprintf("0x%x", h.Arg(6)),
				"x7":         fmt.Sprintf("0x%x", h.Arg(7)),
				"x8":         fmt.Sprintf("0x%x", h.Reg(8)),
				"x9":         fmt.Sprintf("0x%x", h.Reg(9)),
				"x19":        fmt.Sprintf("0x%x", h.Reg(19)),
				"x20":        fmt.Sprintf("0x%x", h.Reg(20)),
				"x29":        fmt.Sprintf("0x%x", h.Reg(29)),
				"sp":         fmt.Sprintf("0x%x", h.SP()),
				"x0Hex":      readHexAt(h.Arg(0), 0x20),
				"x1Hex":      readHexAt(h.Arg(1), 0x20),
				"x2Hex":      readHexAt(h.Arg(2), 0x20),
			})
		})
	}
	_, _ = r.Emu.HookMemWrite(bufferAddr, bufferAddr+bufferSize, func(h *emulator.Hook, addr uint64, size int, value int64) {
		pc := h.PC()
		symbol := h.Emu().NearestSym(pc)
		if value == 0 && strings.Contains(symbol, "libc.so!memset") {
			return
		}
		if changes >= maxChanges {
			return
		}
		changes++
		lr := h.LR()
		x19 := h.Reg(19)
		x20 := h.Reg(20)
		r.trace.Emit("DetectionBuffer", "change", map[string]any{
			"pc":          fmt.Sprintf("0x%x", pc),
			"writeAddr":   fmt.Sprintf("0x%x", addr),
			"writeOffset": fmt.Sprintf("0x%x", addr-bufferAddr),
			"writeSize":   size,
			"value":       fmt.Sprintf("0x%x", uint64(value)),
			"pcSymbol":    symbol,
			"lr":          fmt.Sprintf("0x%x", lr),
			"callerSite":  h.Emu().NearestSym(lr - 4),
			"change":      changes,
			"x0":          fmt.Sprintf("0x%x", h.Arg(0)),
			"x1":          fmt.Sprintf("0x%x", h.Arg(1)),
			"x2":          fmt.Sprintf("0x%x", h.Arg(2)),
			"x3":          fmt.Sprintf("0x%x", h.Arg(3)),
			"x4":          fmt.Sprintf("0x%x", h.Arg(4)),
			"x5":          fmt.Sprintf("0x%x", h.Arg(5)),
			"x6":          fmt.Sprintf("0x%x", h.Arg(6)),
			"x7":          fmt.Sprintf("0x%x", h.Arg(7)),
			"x8":          fmt.Sprintf("0x%x", h.Reg(8)),
			"x9":          fmt.Sprintf("0x%x", h.Reg(9)),
			"x19":         fmt.Sprintf("0x%x", x19),
			"x19Ptr":      readPtr(x19),
			"x19Hex":      readHexAt(x19, 0x10),
			"x20":         fmt.Sprintf("0x%x", x20),
			"x20Hex":      readHexAt(x20, 0x10),
			"x29":         fmt.Sprintf("0x%x", h.Reg(29)),
			"sp":          fmt.Sprintf("0x%x", h.SP()),
			"bufferHex":   hex.EncodeToString(read()),
			"checkValHex": readHexAt(0x40156482, 0x40),
			"hashHex":     readHexAt(hashBufferAddr, hashBufferSize),
		})
	})
}

func (r *QSecRuntime) installMemWatchTrace() {
	if r == nil || r.Emu == nil || r.trace == nil || os.Getenv("QSIGN_TRACE_MEMWATCH") == "" {
		return
	}
	specs := strings.Split(os.Getenv("QSIGN_TRACE_MEMWATCH"), ",")
	maxChanges := 256
	if s := os.Getenv("QSIGN_TRACE_MEMWATCH_LIMIT"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			maxChanges = n
		}
	}
	readHexAt := func(addr uint64, size uint64) string {
		if addr == 0 || size == 0 {
			return ""
		}
		if size > 0x80 {
			size = 0x80
		}
		data, err := r.Emu.ReadBytes(addr, size)
		if err != nil {
			return fmt.Sprintf("read-error:%v", err)
		}
		return hex.EncodeToString(data)
	}
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		parts := strings.SplitN(spec, ":", 2)
		addr, err := strconv.ParseUint(parts[0], 0, 64)
		if err != nil || addr == 0 {
			continue
		}
		size := uint64(0x10)
		if len(parts) == 2 && parts[1] != "" {
			if n, err := strconv.ParseUint(parts[1], 0, 64); err == nil && n > 0 {
				size = n
			}
		}
		start, end := addr, addr+size
		if end <= start {
			continue
		}
		var changes int
		_, _ = r.Emu.HookMemWrite(start, end, func(h *emulator.Hook, writeAddr uint64, writeSize int, value int64) {
			if changes >= maxChanges {
				return
			}
			changes++
			pc := h.PC()
			lr := h.LR()
			r.trace.Emit("MemWatch", "write", map[string]any{
				"range":       fmt.Sprintf("0x%x:0x%x", start, size),
				"writeAddr":   fmt.Sprintf("0x%x", writeAddr),
				"writeOffset": fmt.Sprintf("0x%x", writeAddr-start),
				"writeSize":   writeSize,
				"value":       fmt.Sprintf("0x%x", uint64(value)),
				"pc":          fmt.Sprintf("0x%x", pc),
				"pcSymbol":    h.Emu().NearestSym(pc),
				"lr":          fmt.Sprintf("0x%x", lr),
				"callerSite":  h.Emu().NearestSym(lr - 4),
				"x0":          fmt.Sprintf("0x%x", h.Arg(0)),
				"x1":          fmt.Sprintf("0x%x", h.Arg(1)),
				"x2":          fmt.Sprintf("0x%x", h.Arg(2)),
				"x3":          fmt.Sprintf("0x%x", h.Arg(3)),
				"x4":          fmt.Sprintf("0x%x", h.Arg(4)),
				"x5":          fmt.Sprintf("0x%x", h.Arg(5)),
				"x6":          fmt.Sprintf("0x%x", h.Arg(6)),
				"x7":          fmt.Sprintf("0x%x", h.Arg(7)),
				"x8":          fmt.Sprintf("0x%x", h.Reg(8)),
				"x9":          fmt.Sprintf("0x%x", h.Reg(9)),
				"x19":         fmt.Sprintf("0x%x", h.Reg(19)),
				"x20":         fmt.Sprintf("0x%x", h.Reg(20)),
				"x29":         fmt.Sprintf("0x%x", h.Reg(29)),
				"sp":          fmt.Sprintf("0x%x", h.SP()),
				"rangeHex":    readHexAt(start, size),
			})
		})
	}
}

func loadOptionalPoxy(emu *emulator.Emulator, path string) error {
	if path == "" {
		return nil
	}
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	_, err := emu.LoadLibrary(path)
	return err
}

func (r *QSecRuntime) Close() error {
	if r == nil || r.Emu == nil {
		return nil
	}
	return r.Emu.Close()
}

func (r *QSecRuntime) SetEnv(envData env.Data) {
	if r == nil {
		return
	}
	r.Env = envData
	if r.Global != nil {
		r.Global.Set("qimei36", strings.ToLower(envData.Qimei36))
		r.Global.Set("guid", strings.ToLower(envData.GUID))
		r.Global.Set("uin", fmt.Sprintf("%d", envData.UIN))
	}
}

func (r *QSecRuntime) ChangeUin(envData env.Data) error {
	if r == nil {
		return nil
	}
	r.SetEnv(envData)
	if r.Emu == nil {
		return nil
	}
	uin := fmt.Sprintf("%d", envData.UIN)
	if err := r.InitDtnUin(uin); err != nil {
		return err
	}
	return r.DispatchEvent("Kicked", uin)
}

func (r *QSecRuntime) DispatchEvent(cmd string, uin string) error {
	if r == nil || r.Emu == nil {
		return nil
	}
	signRef := r.NewObjectRef("com/tencent/mobileqq/sign/QQSecuritySign", nil, true)
	if r.Emu.HasNativeMethod("com/tencent/mobileqq/sign/QQSecuritySign", "dispatchEvent", "(Ljava/lang/String;Ljava/lang/String;Lcom/tencent/mobileqq/fe/EventCallback;)V") {
		callbackRef := r.NewObjectRef("com/tencent/mobileqq/fe/EventCallback", nil, true)
		_, err := r.Emu.CallNativeInstance(
			signRef,
			"com/tencent/mobileqq/sign/QQSecuritySign",
			"dispatchEvent",
			"(Ljava/lang/String;Ljava/lang/String;Lcom/tencent/mobileqq/fe/EventCallback;)V",
			emulator.ArgString(cmd),
			emulator.ArgString(uin),
			emulator.ArgRef(callbackRef),
		)
		return err
	}
	_, err := r.Emu.CallNativeInstance(
		signRef,
		"com/tencent/mobileqq/sign/QQSecuritySign",
		"dispatchEvent",
		"(Ljava/lang/String;Ljava/lang/String;)V",
		emulator.ArgString(cmd),
		emulator.ArgString(uin),
	)
	return err
}

func (r *QSecRuntime) NewObjectRef(className string, value any, unique bool) dvm.Ref {
	if unique {
		if ref, ok := r.objects[className]; ok {
			return ref
		}
	}
	ref := r.VM.NewObject(r.VM.ResolveClass(className), value)
	if unique {
		r.objects[className] = ref
	}
	return ref
}

func (r *QSecRuntime) installHooks() {
	if r == nil || r.Emu == nil {
		return
	}
	r.installDlopenHooks()
	_ = r.Emu.ReplaceSymbol("memcmp", func(h *emulator.Hook) uint64 {
		left := h.Arg(0)
		right := h.Arg(1)
		size := h.Arg(2)
		if left > 0x100000000 || right > 0x100000000 {
			return nativeMinusOne()
		}
		a, errA := h.Emu().ReadBytes(left, size)
		b, errB := h.Emu().ReadBytes(right, size)
		if errA != nil || errB != nil {
			return nativeMinusOne()
		}
		return uint64(int64(memcmpBytes(a, b)))
	})
	_ = r.Emu.ReplaceSymbol("strlen", func(h *emulator.Hook) uint64 {
		ptr := h.Arg(0)
		if _, ok := h.Emu().FindMemoryRegion(ptr); !ok && ptr >= 0x20000000 && ptr <= 0x30000000 {
			return nativeMinusOne()
		}
		text, err := h.Emu().ReadCString(ptr)
		if err != nil {
			return nativeMinusOne()
		}
		return uint64(len(text))
	})
	_ = r.Emu.ReplaceSymbol("memcpy", func(h *emulator.Hook) uint64 {
		dest := h.Arg(0)
		src := h.Arg(1)
		size := h.Arg(2)
		data, err := h.Emu().ReadBytes(src, size)
		if err == nil {
			if detection := qjni.DetectMemcpy(data); detection != nil {
				r.Global.Set("Detection", detection)
				r.Global.Set("Detection.source", "memcpy")
				lr := h.LR()
				callsite := uint64(0)
				if lr >= 4 {
					callsite = lr - 4
				}
				parentLR := uint64(0)
				parentCallsite := uint64(0)
				if fp := h.Reg(29); fp != 0 {
					if value, err := h.Emu().ReadU64(fp + 8); err == nil {
						parentLR = value
						if parentLR >= 4 {
							parentCallsite = parentLR - 4
						}
					}
				}
				if r.trace != nil {
					r.trace.Emit("Detection", "memcpy", map[string]any{
						"dest":           fmt.Sprintf("0x%x", dest),
						"src":            fmt.Sprintf("0x%x", src),
						"size":           size,
						"lr":             fmt.Sprintf("0x%x", lr),
						"callsite":       fmt.Sprintf("0x%x", callsite),
						"caller":         h.Emu().NearestSym(callsite),
						"parentLR":       fmt.Sprintf("0x%x", parentLR),
						"parentCallsite": fmt.Sprintf("0x%x", parentCallsite),
						"parentCaller":   h.Emu().NearestSym(parentCallsite),
						"checkVal":       detection.CheckVal,
						"xorVal":         detection.XorVal,
						"maskVal":        detection.MaskVal,
						"bitVal":         detection.BitVal,
					})
				}
				if r.verbose {
					fmt.Printf("[qsign] Detection memcpy dest=0x%x src=0x%x size=%d lr=0x%x callsite=0x%x (%s) parent=0x%x (%s) checkVal=%x\n",
						dest, src, size, lr, callsite, h.Emu().NearestSym(callsite), parentCallsite, h.Emu().NearestSym(parentCallsite), data)
				}
			}
			if patched := patchExecutableMemcpyPayload(h.Emu(), dest, data); patched {
				_ = h.Emu().WriteBytes(src, data)
			}
			_ = h.Emu().WriteBytes(dest, data)
		}
		return dest
	})
}

func (r *QSecRuntime) installDlopenHooks() {
	for _, name := range []string{"dlopen", "android_dlopen_ext"} {
		symbol := name
		_, _ = r.Emu.HookSymbol(symbol, func(h *emulator.Hook) {
			path, err := h.Emu().ReadCString(h.Arg(0))
			if err != nil {
				return
			}
			block := path == "libfekit.so"
			if r.trace != nil {
				r.trace.Emit("NativeHook", symbol, map[string]any{
					"path":    path,
					"mode":    fmt.Sprintf("0x%x", h.Arg(1)),
					"blocked": block,
					"lr":      fmt.Sprintf("0x%x", h.LR()),
					"caller":  h.Emu().NearestSym(h.LR() - 4),
				})
			}
			if !block {
				return
			}
			h.SetArg(0, nativeMinusOne())
			h.SetPC(h.LR())
		})
	}
}

func nativeMinusOne() uint64 {
	return ^uint64(0)
}

func memcmpBytes(a []byte, b []byte) int32 {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return int32(a[i]) - int32(b[i])
		}
	}
	return int32(len(a) - len(b))
}

func patchExecutableMemcpyPayload(emu *emulator.Emulator, dest uint64, data []byte) bool {
	region, ok := emu.FindMemoryRegion(dest)
	if !ok || region.Prot&emulator.ProtExec == 0 {
		return false
	}
	patched := false
	for i := 0; i+4 <= len(data); i += 4 {
		if isARM64STRB(data[i : i+4]) {
			copy(data[i:i+4], []byte{0x1f, 0x20, 0x03, 0xd5})
			patched = true
		}
	}
	return patched
}

func isARM64STRB(raw []byte) bool {
	if len(raw) < 4 {
		return false
	}
	word := uint32(raw[0]) | uint32(raw[1])<<8 | uint32(raw[2])<<16 | uint32(raw[3])<<24
	switch {
	case word&0xff000000 == 0x39000000: // STRB (unsigned immediate)
		return true
	case word&0xff200c00 == 0x38000000: // STRB (unscaled/pre-index/post-index)
		return true
	case word&0xffe00c00 == 0x38200000: // STRB (register)
		return true
	default:
		return false
	}
}

func (r *QSecRuntime) InitFEKit() error {
	if _, ok := r.Global.Get("fekit"); ok {
		return nil
	}
	uin := fmt.Sprintf("%d", r.Env.UIN)
	if r.Env.UIN == 0 {
		uin = "0"
	}
	r.Global.Set("uin", uin)
	if _, ok := r.Global.Get("FEBound"); !ok {
		r.Global.Set("FEBound", true)
	}

	if err := r.InitSafeMode(false); err != nil {
		return err
	}

	contextRef := r.NewObjectRef("android/content/Context", nil, true)
	loggerRef := r.NewObjectRef("com/tencent/mobileqq/fe/IFEKitLog", nil, false)
	if err := r.InitDtnLog(loggerRef); err != nil {
		return err
	}

	if err := r.InitDtnContext(contextRef); err != nil {
		return err
	}

	r.Global.Set("call", "initUin")
	if err := r.QSecDoSomething(contextRef); err != nil {
		return err
	}
	if err := r.InitDtnUin("0"); err != nil {
		return err
	}

	if err := r.SetChannelProxy(r.NewObjectRef("com/tencent/mobileqq/channel/ChannelProxy", nil, false)); err != nil {
		return err
	}
	if err := r.SetCmdWhiteListChangeCallback(r.NewObjectRef("com/tencent/mobileqq/channel/ChannelProxy", nil, false)); err != nil {
		return err
	}

	if err := r.InitReport(); err != nil {
		return err
	}
	if _, err := r.Emu.RunThreadSlices(r.threadSlices(initThreadSlices)); err != nil {
		return err
	}
	return nil
}

func (r *QSecRuntime) QSecDoSomething(contextRef dvm.Ref) error {
	if r == nil || r.Emu == nil {
		return nil
	}
	if contextRef == 0 {
		contextRef = r.NewObjectRef("android/content/Context", nil, true)
	}
	qsecRef := r.NewObjectRef("com/tencent/mobileqq/qsec/qsecurity/QSec", nil, true)
	_, err := r.Emu.CallNativeInstance(
		qsecRef,
		"com/tencent/mobileqq/qsec/qsecurity/QSec",
		"doSomething",
		"(Landroid/content/Context;I)I",
		emulator.ArgRef(contextRef),
		emulator.ArgInt(1),
	)
	return err
}

func (r *QSecRuntime) InitDtnLog(loggerRef dvm.Ref) error {
	if r == nil || r.Emu == nil {
		return nil
	}
	if loggerRef == 0 {
		loggerRef = r.NewObjectRef("com/tencent/mobileqq/fe/IFEKitLog", nil, false)
	}
	dtnRef := r.NewObjectRef("com/tencent/mobileqq/dt/Dtn", nil, true)
	_, err := r.Emu.CallNativeInstance(
		dtnRef,
		"com/tencent/mobileqq/dt/Dtn",
		"initLog",
		"(Lcom/tencent/mobileqq/fe/IFEKitLog;)V",
		emulator.ArgRef(loggerRef),
	)
	return err
}

func (r *QSecRuntime) InitDtnContext(contextRef dvm.Ref) error {
	if r == nil || r.Emu == nil {
		return nil
	}
	if contextRef == 0 {
		contextRef = r.NewObjectRef("android/content/Context", nil, true)
	}
	dtnRef := r.NewObjectRef("com/tencent/mobileqq/dt/Dtn", nil, true)
	if r.Emu.HasNativeMethod("com/tencent/mobileqq/dt/Dtn", "initContext", "(Landroid/content/Context;)V") {
		if _, err := r.Emu.CallNativeInstance(
			dtnRef,
			"com/tencent/mobileqq/dt/Dtn",
			"initContext",
			"(Landroid/content/Context;)V",
			emulator.ArgRef(contextRef),
		); err == nil {
			return nil
		}
	}
	filesDir := profile.DtnFilesDir(r.Env.PackageName())
	_, err := r.Emu.CallNativeInstance(
		dtnRef,
		"com/tencent/mobileqq/dt/Dtn",
		"initContext",
		"(Landroid/content/Context;Ljava/lang/String;)V",
		emulator.ArgRef(contextRef),
		emulator.ArgString(filesDir),
	)
	return err
}

func (r *QSecRuntime) InitDtnUin(uin string) error {
	if r == nil || r.Emu == nil {
		return nil
	}
	dtnRef := r.NewObjectRef("com/tencent/mobileqq/dt/Dtn", nil, true)
	_, err := r.Emu.CallNativeInstance(
		dtnRef,
		"com/tencent/mobileqq/dt/Dtn",
		"initUin",
		"(Ljava/lang/String;)V",
		emulator.ArgString(uin),
	)
	return err
}

func (r *QSecRuntime) InitReport() error {
	if r == nil || r.Emu == nil {
		return nil
	}
	channelRef := r.NewObjectRef("com/tencent/mobileqq/channel/ChannelManager", nil, true)
	if r.Emu.HasNativeMethod("com/tencent/mobileqq/channel/ChannelManager", "initReport", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V") {
		_, err := r.Emu.CallNativeInstance(
			channelRef,
			"com/tencent/mobileqq/channel/ChannelManager",
			"initReport",
			"(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
			emulator.ArgString(r.Env.Qua()),
			emulator.ArgString(profile.ReportVersion),
			emulator.ArgString(profile.ReportAndroidOS),
			emulator.ArgString(profile.ReportDevice()),
			emulator.ArgString(r.Env.Qimei36),
			emulator.ArgString(r.Env.GUID),
		)
		return err
	}
	_, err := r.Emu.CallNativeInstance(
		channelRef,
		"com/tencent/mobileqq/channel/ChannelManager",
		"initReport",
		"(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
		emulator.ArgString(r.Env.Qua()),
		emulator.ArgString(profile.ReportVersion),
		emulator.ArgString(profile.ReportAndroidOS),
		emulator.ArgString(profile.ReportDevice()),
	)
	return err
}

func (r *QSecRuntime) SetChannelProxy(proxyRef dvm.Ref) error {
	if r == nil || r.Emu == nil {
		return nil
	}
	if proxyRef == 0 {
		proxyRef = r.NewObjectRef("com/tencent/mobileqq/channel/ChannelProxy", nil, true)
	}
	channelRef := r.NewObjectRef("com/tencent/mobileqq/channel/ChannelManager", nil, true)
	_, err := r.Emu.CallNativeInstance(
		channelRef,
		"com/tencent/mobileqq/channel/ChannelManager",
		"setChannelProxy",
		"(Lcom/tencent/mobileqq/channel/ChannelProxy;)V",
		emulator.ArgRef(proxyRef),
	)
	return err
}

func (r *QSecRuntime) SetCmdWhiteListChangeCallback(proxyRef dvm.Ref) error {
	if r == nil || r.Emu == nil {
		return nil
	}
	if proxyRef == 0 {
		proxyRef = r.NewObjectRef("com/tencent/mobileqq/channel/ChannelProxy", nil, true)
	}
	channelRef := r.NewObjectRef("com/tencent/mobileqq/channel/ChannelManager", nil, true)
	_, err := r.Emu.CallNativeInstance(
		channelRef,
		"com/tencent/mobileqq/channel/ChannelManager",
		"setCmdWhiteListChangeCallback",
		"(Lcom/tencent/mobileqq/fe/CmdWhiteListChangeCallback;)V",
		emulator.ArgRef(proxyRef),
	)
	return err
}

func (r *QSecRuntime) Sign(req sign.Request) (*sign.Result, error) {
	r.Global.Set("call", "sign")
	if _, err := r.Emu.RunThreadSlices(r.threadSlices(preSignThreadSlices)); err != nil {
		return nil, err
	}
	qsecRef := r.NewObjectRef("com/tencent/mobileqq/qsec/qsecurity/QSec", nil, true)
	signRef := r.NewObjectRef("com/tencent/mobileqq/sign/QQSecuritySign", nil, true)
	seq := make([]byte, 4)
	binary.BigEndian.PutUint32(seq, uint32(req.Seq))
	ret, err := r.Emu.CallNativeInstance(
		signRef,
		"com/tencent/mobileqq/sign/QQSecuritySign",
		"getSign",
		"(Lcom/tencent/mobileqq/qsec/qsecurity/QSec;Ljava/lang/String;Ljava/lang/String;[B[BLjava/lang/String;)Lcom/tencent/mobileqq/sign/QQSecuritySign$SignResult;",
		emulator.ArgRef(qsecRef),
		emulator.ArgString(req.Qua),
		emulator.ArgString(req.Cmd),
		emulator.ArgBytes(req.Buffer),
		emulator.ArgBytes(seq),
		emulator.ArgString(req.UIN),
	)
	if err != nil {
		return nil, err
	}
	if _, err := r.Emu.RunThreadSlices(r.threadSlices(postSignThreadSlices)); err != nil {
		return nil, err
	}
	obj := r.Emu.NativeObject(ret)
	if obj == nil {
		return nil, fmt.Errorf("getSign returned null")
	}
	result, ok := obj.Value.(*sign.Result)
	if !ok {
		return nil, fmt.Errorf("getSign returned unexpected object %T", obj.Value)
	}
	return result, nil
}

func (r *QSecRuntime) RequestToken() error {
	if r == nil || r.Emu == nil {
		return nil
	}
	signRef := r.NewObjectRef("com/tencent/mobileqq/sign/QQSecuritySign", nil, true)
	_, err := r.Emu.CallNativeInstance(
		signRef,
		"com/tencent/mobileqq/sign/QQSecuritySign",
		"requestToken",
		"()V",
	)
	return err
}

func (r *QSecRuntime) InitSafeMode(safe bool) error {
	if r == nil || r.Emu == nil {
		return nil
	}
	signRef := r.NewObjectRef("com/tencent/mobileqq/sign/QQSecuritySign", nil, true)
	_, err := r.Emu.CallNativeInstance(
		signRef,
		"com/tencent/mobileqq/sign/QQSecuritySign",
		"initSafeMode",
		"(Z)V",
		emulator.ArgBool(safe),
	)
	return err
}

func (r *QSecRuntime) Energy(req qq.EnergyRequest) ([]byte, error) {
	r.Global.Set("call", "energy")
	ref := r.NewObjectRef("com/tencent/mobileqq/qsec/qsecdandelionsdk/Dandelion", nil, true)
	ret, err := r.Emu.CallNativeInstance(
		ref,
		"com/tencent/mobileqq/qsec/qsecdandelionsdk/Dandelion",
		"energy",
		"(Ljava/lang/Object;Ljava/lang/Object;)[B",
		emulator.ArgString(req.Data),
		emulator.ArgBytes(req.Salt),
	)
	if err != nil {
		return nil, err
	}
	return r.nativeByteResult(ret, "Dandelion.energy")
}

func (r *QSecRuntime) OnNativeReceive(cmd string, data []byte, callbackID int64) error {
	if r == nil || r.Emu == nil {
		return nil
	}
	ref := r.NewObjectRef("com/tencent/mobileqq/channel/ChannelManager", nil, true)
	if r.Emu.HasNativeMethod("com/tencent/mobileqq/channel/ChannelManager", "onNativeReceive", "(Ljava/lang/String;[BZJ)V") {
		_, err := r.Emu.CallNativeInstance(
			ref,
			"com/tencent/mobileqq/channel/ChannelManager",
			"onNativeReceive",
			"(Ljava/lang/String;[BZJ)V",
			emulator.ArgString(cmd),
			emulator.ArgBytes(data),
			emulator.ArgBool(true),
			emulator.ArgLong(callbackID),
		)
		return err
	}
	_, err := r.Emu.CallNativeInstance(
		ref,
		"com/tencent/mobileqq/channel/ChannelManager",
		"onNativeReceive",
		"(Ljava/lang/String;[BZIJ)V",
		emulator.ArgString(cmd),
		emulator.ArgBytes(data),
		emulator.ArgBool(true),
		emulator.ArgInt(1000),
		emulator.ArgLong(callbackID),
	)
	return err
}

func (r *QSecRuntime) CmdWhiteList() ([]string, error) {
	if r == nil || r.Emu == nil {
		return nil, nil
	}
	ref := r.NewObjectRef("com/tencent/mobileqq/channel/ChannelManager", nil, true)
	ret, err := r.Emu.CallNativeInstance(
		ref,
		"com/tencent/mobileqq/channel/ChannelManager",
		"getCmdWhiteList",
		"()Ljava/util/ArrayList;",
	)
	if err != nil {
		return nil, err
	}
	obj := r.Emu.NativeObject(ret)
	if obj == nil {
		return nil, fmt.Errorf("ChannelManager.getCmdWhiteList returned null")
	}
	return stringListValue(obj.Value, "ChannelManager.getCmdWhiteList")
}

func (r *QSecRuntime) GetEst() ([]byte, error) {
	contextRef := r.NewObjectRef("android/content/Context", nil, true)
	ref := r.NewObjectRef("com/tencent/mobileqq/qsec/qsecest/QsecEst", nil, true)
	ret, err := r.Emu.CallNativeInstance(
		ref,
		"com/tencent/mobileqq/qsec/qsecest/QsecEst",
		"d",
		"(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)[B",
		emulator.ArgRef(contextRef),
		emulator.ArgString(r.Env.GUID),
		emulator.ArgString(""),
	)
	if err != nil {
		return nil, err
	}
	data, err := r.nativeByteResult(ret, "QsecEst.d")
	if err != nil {
		return nil, err
	}
	r.storeEstData(data)
	return data, nil
}

func (r *QSecRuntime) EstInfo() (string, error) {
	return r.estInfoFromGlobal(), nil
}

func (r *QSecRuntime) estInfoFromGlobal() string {
	if r == nil || r.Global == nil {
		return "e_null"
	}
	value, ok := r.Global.Get("est_data")
	if !ok || value == nil {
		return "e_null"
	}
	switch typed := value.(type) {
	case []byte:
		if typed == nil {
			return "e_null"
		}
		return base64.StdEncoding.EncodeToString(typed)
	case *dvm.Object:
		if typed == nil || typed.Value == nil {
			return "e_null"
		}
		if data, ok := typed.Value.([]byte); ok {
			return base64.StdEncoding.EncodeToString(data)
		}
	}
	return "e_null"
}

func (r *QSecRuntime) GetXwDebugID(uin string) ([]byte, error) {
	ref := r.NewObjectRef("com/tencent/mobileqq/qsec/qsecurity/QSec", nil, true)
	ret, err := r.Emu.CallNativeInstance(
		ref,
		"com/tencent/mobileqq/qsec/qsecurity/QSec",
		"getXwDebugID",
		"(Ljava/lang/String;)[B",
		emulator.ArgString(uin),
	)
	if err != nil {
		return nil, err
	}
	return r.nativeByteResult(ret, "QSec.getXwDebugID")
}

func (r *QSecRuntime) ByteData(req qq.ByteDataRequest) ([]byte, error) {
	contextRef := r.NewObjectRef("android/content/Context", nil, true)
	if r.Emu.HasNativeMethod("com/tencent/mobileqq/qsec/qsecprotocol/ByteData", "getByte", "(Landroid/content/Context;Ljava/lang/Object;)[B") {
		ref := r.NewObjectRef("com/tencent/mobileqq/qsec/qsecprotocol/ByteData", nil, true)
		argsRef := r.byteDataArgs(req)
		ret, err := r.Emu.CallNativeInstance(
			ref,
			"com/tencent/mobileqq/qsec/qsecprotocol/ByteData",
			"getByte",
			"(Landroid/content/Context;Ljava/lang/Object;)[B",
			emulator.ArgRef(contextRef),
			emulator.ArgRef(argsRef),
		)
		if err != nil {
			return nil, err
		}
		return r.nativeByteResult(ret, "ByteData.getByte")
	}
	ref := r.NewObjectRef("com/tencent/secprotocol/ByteData", nil, true)
	argsRef := r.byteDataArgs(req)
	ret, err := r.Emu.CallNativeInstance(
		ref,
		"com/tencent/secprotocol/ByteData",
		"getByte",
		"(Landroid/content/Context;JJJJLjava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)[B",
		emulator.ArgRef(contextRef),
		emulator.ArgLong(1),
		emulator.ArgLong(0),
		emulator.ArgLong(0),
		emulator.ArgLong(0),
		emulator.ArgRef(argsRef),
		emulator.ArgString(""),
		emulator.ArgString(req.UIN),
		emulator.ArgBytes(req.Salt),
	)
	if err != nil {
		return nil, err
	}
	return r.nativeByteResult(ret, "ByteData.getByte")
}

func (r *QSecRuntime) byteDataArgs(req qq.ByteDataRequest) dvm.Ref {
	guid := req.GUID
	if guid == "" {
		guid = r.Env.GUID
	}
	args := []string{"1", "1", req.UIN, req.Data, guid, "0", "", "init", r.Env.PackageName() + ":MSF"}
	return r.VM.NewObject(r.VM.ResolveClass("[Ljava/lang/String;"), args)
}

func (r *QSecRuntime) nativeByteResult(ret uint64, name string) ([]byte, error) {
	obj := r.Emu.NativeObject(ret)
	if obj == nil {
		return nil, fmt.Errorf("%s returned null", name)
	}
	data, ok := obj.Value.([]byte)
	if !ok {
		return nil, fmt.Errorf("%s returned unexpected object %T", name, obj.Value)
	}
	out := make([]byte, len(data))
	copy(out, data)
	return out, nil
}

func stringListValue(value any, name string) ([]string, error) {
	switch typed := value.(type) {
	case []string:
		out := make([]string, len(typed))
		copy(out, typed)
		return out, nil
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			switch v := item.(type) {
			case string:
				out = append(out, v)
			case *dvm.Object:
				text, ok := v.Value.(string)
				if !ok {
					return nil, fmt.Errorf("%s returned non-string item %T", name, v.Value)
				}
				out = append(out, text)
			default:
				return nil, fmt.Errorf("%s returned non-string item %T", name, item)
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%s returned unexpected object %T", name, value)
	}
}

func (r *QSecRuntime) storeEstData(data []byte) {
	if r == nil || r.Global == nil {
		return
	}
	copied := make([]byte, len(data))
	copy(copied, data)
	r.Global.Set("est_data", copied)
}

func feboundTransform(opts Options) func(mode int32, data []byte) []byte {
	kRoot := filepath.Join(opts.RepoRoot)
	transformer, err := febound.Load(opts.Config.DTConfigPath(kRoot, opts.Protocol))
	if err != nil {
		return nil
	}
	return transformer.Transform
}

type FileResolverOptions struct {
	Env             env.Data
	RandomSeed      string
	RepoRoot        string
	Config          *config.Config
	Protocol        config.Protocol
	AllowUrandom    func() bool
	UrandomErrno    int
	UrandomErrPath  string
	UrandomFallback bool
	Trace           *tracejson.Sink
}

func FileResolver(opts FileResolverOptions, randomTracker func(RandomRead)) func(string) ([]byte, bool, error) {
	var randomOffset uint64
	emit := func(path string, handled bool, data []byte, err error) {
		if opts.Trace == nil {
			return
		}
		errText := ""
		if err != nil {
			errText = err.Error()
		}
		opts.Trace.Emit("FileResolver", "resolve", map[string]any{
			"path":    path,
			"handled": handled,
			"success": handled && err == nil,
			"size":    len(data),
			"error":   errText,
		})
	}
	return func(path string) ([]byte, bool, error) {
		resolve := func(data []byte, handled bool, err error) ([]byte, bool, error) {
			emit(path, handled, data, err)
			return data, handled, err
		}
		switch path {
		case "/dev/urandom":
			if opts.AllowUrandom != nil && !opts.AllowUrandom() {
				errno := opts.UrandomErrno
				if errno == 0 {
					errno = 2
				}
				errPath := opts.UrandomErrPath
				if errPath == "" {
					errPath = path
				}
				return resolve(nil, true, emulator.FileError(errno, errPath))
			}
			if opts.UrandomFallback {
				return resolve(nil, false, nil)
			}
			offset := randomOffset
			data, pinned := randomBytes(profile.RandomReadSize, opts.RandomSeed, offset)
			randomOffset += uint64(len(data))
			if randomTracker != nil {
				randomTracker(newRandomRead(path, data, opts.RandomSeed, pinned, offset))
			}
			return resolve(data, true, nil)
		case "/proc/cpuinfo":
			return resolve(profile.RuntimeCPUInfo(), true, nil)
		case "/proc/meminfo":
			return resolve(profile.RuntimeMemInfo(), true, nil)
		case "/proc/self/status":
			return resolve(profile.RuntimeProcStatus(0), true, nil)
		case "/proc/self/maps":
			if data, ok := kotlinMapsFixture(opts); ok {
				return resolve(data, true, nil)
			}
			return resolve(nil, false, nil)
		case "/proc/stat":
			return resolve(profile.RuntimeProcStat(), true, nil)
		case "/sys/devices/soc0/serial_number":
			return resolve(profile.RuntimeSOCSerialNumber(), true, nil)
		case "/proc/sys/kernel/random/boot_id":
			return resolve(profile.RuntimeBootID(""), true, nil)
		case "/proc/self/attr/prev":
			return resolve(profile.RuntimeSELinuxPreviousContext(), true, nil)
		case "/proc/self/cmdline", "/proc/stat/cmdline":
			return resolve(profile.RuntimeCmdline(opts.Env.PackageName()), true, nil)
		}
		if isProcPIDCmdline(path) {
			return resolve(profile.RuntimeCmdline(opts.Env.PackageName()), true, nil)
		}
		if profile.RuntimeNullFile(path) {
			return resolve([]byte{}, true, nil)
		}
		if data, ok, err := realFileMapping(opts, path); ok {
			return resolve(data, true, err)
		}
		if data, ok := profile.RuntimeCPUFreq(path); ok {
			return resolve(data, true, nil)
		}
		if strings.Contains(path, "star_est.xml") {
			return resolve(profile.RuntimeStarESTXML(), true, nil)
		}
		if errno, ok := profile.RuntimeFailureErrno(path); ok {
			return resolve(nil, true, emulator.FileError(errno, path))
		}
		if errno, ok := profile.RuntimeDataUserErrno(path); ok {
			return resolve(nil, true, emulator.FileError(errno, path))
		}
		if strings.Contains(path, "system_android_l2") || strings.Contains(path, "android_lq") {
			return resolve(profile.RuntimeQSecDataFile(), true, nil)
		}
		if profile.RuntimeEmptyReadablePath(opts.Env.PackageName(), path) {
			return resolve([]byte{}, true, nil)
		}
		return resolve(nil, false, nil)
	}
}

func isProcPIDCmdline(path string) bool {
	if !strings.HasPrefix(path, "/proc/") || !strings.HasSuffix(path, "/cmdline") {
		return false
	}
	pid := strings.TrimSuffix(strings.TrimPrefix(path, "/proc/"), "/cmdline")
	if pid == "" {
		return false
	}
	for _, ch := range pid {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}

func realFileMapping(opts FileResolverOptions, guest string) ([]byte, bool, error) {
	repoRoot := opts.RepoRoot
	if repoRoot == "" {
		repoRoot = ".."
	}
	kRoot := filepath.Join(repoRoot)
	commonFiles := commonFilesPath(opts, kRoot)
	if guest == profile.APKPath(opts.Env.PackageName()) {
		return readRequiredGuestFile(commonFiles, "dummy.apk", guest)
	}
	if guest == profile.NativeLibraryDir(opts.Env.PackageName())+"/libfekit.so" {
		data, err := os.ReadFile(coreLibraryFilePath(opts, kRoot, "libfekit.so"))
		return data, true, err
	}
	if opts.Config == nil {
		return nil, false, nil
	}
	switch guest {
	case profile.NativeLibraryDir(opts.Env.PackageName()) + "/libwtecdh.so":
		data, err := os.ReadFile(coreLibraryFilePath(opts, kRoot, "libwtecdh.so"))
		if err == nil {
			return data, true, nil
		}
		return profile.RuntimeELFStub(), true, nil
	case "/system/lib/libc.so":
		return readGuestFile(commonFiles, "libc.so", guest)
	case "/system/bin/sh":
		return readGuestFile(commonFiles, "sh", guest)
	case "/system/bin/ls":
		return readGuestFile(commonFiles, "ls", guest)
	default:
		return nil, false, nil
	}
}

func commonFilesPath(opts FileResolverOptions, kRoot string) string {
	if opts.Config != nil && opts.Config.CommonFiles != "" {
		return opts.Config.CommonFilesPath(kRoot)
	}
	return filepath.Join(kRoot, "qsign", "library", "common")
}

func coreLibraryFilePath(opts FileResolverOptions, kRoot string, name string) string {
	protocolPath := opts.Protocol.Path
	if protocolPath == "" {
		protocolPath = opts.Env.Protocol.Path
	}
	return filepath.Join(kRoot, "qsign", protocolPath, name)
}

func readRequiredGuestFile(dir string, name string, guest string) ([]byte, bool, error) {
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err == nil {
		return data, true, nil
	}
	return nil, true, emulator.FileError(profile.ErrnoENOENT, guest)
}

func readGuestFile(dir string, name string, guest string) ([]byte, bool, error) {
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err == nil {
		return data, true, nil
	}
	return profile.RuntimeELFStub(), true, nil
}

func kotlinMapsFixture(opts FileResolverOptions) ([]byte, bool) {
	repoRoot := opts.RepoRoot
	if repoRoot == "" {
		repoRoot = ".."
	}
	path := filepath.Join(repoRoot, "qsign", "internal", "runtime", "testdata", "maps.kt")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	text := string(data)
	start := strings.Index(text, `"""`)
	if start < 0 {
		return nil, false
	}
	text = text[start+3:]
	end := strings.LastIndex(text, `"""`)
	if end < 0 {
		return nil, false
	}
	body := strings.TrimSpace(text[:end])
	lines := strings.Split(body, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimLeft(line, " \t")
	}
	return []byte(strings.Join(lines, "\n") + "\n"), true
}

func DirResolver(envData env.Data, pid ...int) func(string) ([]emulator.DirEntry, bool, error) {
	runtimePID := 0
	if len(pid) > 0 {
		runtimePID = pid[0]
	}
	return func(path string) ([]emulator.DirEntry, bool, error) {
		entries, ok := profile.RuntimeDirEntries(envData.PackageName(), runtimePID, path)
		if !ok {
			return nil, false, nil
		}
		out := make([]emulator.DirEntry, len(entries))
		for i, entry := range entries {
			out[i] = emulator.DirEntry{Name: entry.Name, Dir: entry.Dir}
		}
		return out, true, nil
	}
}

func deterministicRandom(size int, randomSeed string, offset uint64) []byte {
	seed := []byte(randomSeed)
	if len(seed) == 0 {
		seed = []byte(profile.DefaultRandomSeed)
	}
	out := make([]byte, size)
	for i := range out {
		pos := offset + uint64(i)
		out[i] = seed[int(pos%uint64(len(seed)))] ^ byte(pos*31)
	}
	return out
}

func randomBytes(size int, randomSeed string, offset uint64) ([]byte, bool) {
	if randomSeed != "" {
		return deterministicRandom(size, randomSeed, offset), true
	}
	out := make([]byte, size)
	if _, err := cryptoRand.Read(out); err == nil {
		return out, false
	}
	return deterministicRandom(size, profile.DefaultRandomSeed, offset), true
}

func newRandomRead(path string, data []byte, seed string, pinned bool, offset uint64) RandomRead {
	sum := sha256.Sum256(data)
	prefixSize := 32
	if len(data) < prefixSize {
		prefixSize = len(data)
	}
	return RandomRead{
		Path:   path,
		Size:   len(data),
		Seed:   seed,
		Pinned: pinned,
		Offset: offset,
		SHA256: hex.EncodeToString(sum[:]),
		Prefix: hex.EncodeToString(data[:prefixSize]),
	}
}

func PropertyProvider(envData env.Data) func(string) (string, bool) {
	props := profile.AndroidProperties()
	return func(key string) (string, bool) {
		value, ok := props[key]
		return value, ok
	}
}

func seedGlobal(global *GlobalStore, envData env.Data) {
	global.Set("PACKET", []channel.SsoPacket{})
	global.Set("qimei36", strings.ToLower(envData.Qimei36))
	global.Set("guid", strings.ToLower(envData.GUID))
	global.Set("uin", fmt.Sprintf("%d", envData.UIN))
}

func applyClassLookupStrategy(emu *emulator.Emulator, packageName string) {
	if emu == nil {
		return
	}
	allow, deny := classLookupLists(packageName)
	emu.SetFoundClassFilter(allow)
	emu.SetNotFoundClasses(deny)
}

func classLookupLists(packageName string) ([]string, []string) {
	switch packageName {
	case profile.DefaultPackageName, "com.tencent.tim":
		return ClassAllowList(), nil
	default:
		return nil, NotFoundClasses()
	}
}

func NotFoundClasses() []string {
	return []string{
		"com/tencent/mobileqq/dt/Dc",
		"com/tencent/mobileqq/dt/Dte",
		"com/tencent/mobileqq/dt/app/Cbaz",
	}
}

func ClassAllowList() []string {
	return []string{
		"oicq/wlogin_sdk/pow/ClientPow",
		"com/tencent/mobileqq/channel/ChannelProxy",
		"com/tencent/mobileqq/channel/ChannelManager",
		"com/tencent/mobileqq/sign/QQSecuritySign",
		"com/tencent/mobileqq/sign/QQSecuritySign$SignResult",
		"com/tencent/mobileqq/fe/utils/DeepSleepDetector",
		"com/tencent/mobileqq/fe/IFEKitLog",
		"com/tencent/mobileqq/dt/Dtn",
		"com/tencent/mobileqq/dt/app/Dtc",
		"com/tencent/mobileqq/dt/model/FEBound",
		"com/tencent/mobileqq/qsec/qsecdandelionsdk/Dandelion",
		"com/tencent/mobileqq/qsec/qsecprotocol/ByteData",
		"com/tencent/secprotocol/ByteData",
		"com/tencent/mobileqq/qsec/qseccodec/SecCipher",
		"com/tencent/mobileqq/qsec/qsecurity/QSec",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig",
		"com/tencent/mobileqq/qsec/qsecest/QsecEst",
		"com/tencent/qqprotect/qsec/QSecFramework",
		"dalvik/system/BaseDexClassLoader",
		"android/content/pm/IPackageManager$Stub",
		"android/os/ServiceManager",
		"android/os/IBinder",
		"android/os/Process",
		"android/content/Context",
		"android/content/ContentResolver",
		"android/provider/Settings$System",
		"android/os/Build$VERSION",
		"android/content/pm/ApplicationInfo",
		"java/io/File",
		"java/lang/Integer",
		"java/lang/Object",
		"java/util/ArrayList",
		"java/lang/ClassLoader",
		"java/lang/Thread",
		"java/lang/String",
		"com/tencent/qimei/uin/U",
		"com/tencent/qimei/u/b",
	}
}
