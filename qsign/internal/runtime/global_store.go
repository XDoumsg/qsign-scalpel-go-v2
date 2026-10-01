package runtime

import (
	"encoding/hex"
	"fmt"
	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/emulator"
	"os"
	"path/filepath"
	"qsign/internal/channel"
	"qsign/internal/env"
	qjni "qsign/internal/jni"
	"qsign/internal/profile"
	"strings"
	"sync/atomic"
)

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

func initThreadSlices(s threadSlices) int { return s.init }

func preSignThreadSlices(s threadSlices) int { return s.pre }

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
		AssetRoot:   opts.AssetRoot,
		Engine:      opts.Engine,
		JNI:         opts.JNI,
		ProcessName: opts.Env.PackageName(),
		ModuleGuestPath: func(name string) string {
			if name == filepath.Base(opts.Config.LibraryPath(opts.RepoRoot, opts.Protocol)) {
				return profile.NativeLibraryDir(opts.Env.PackageName()) + "/libfekit.so"
			}
			return ""
		},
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
			// Device reads use gonidbg's per-emulator source shared with auxv/getrandom.
			UrandomFallback: true,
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
		Config:  opts.Config,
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
	rt.installMemcpyDetectionHook()
	rt.installTrampolineTrace()
	rt.installDetectionNativeTrace()
	rt.installDetectionBufferTrace()
	rt.installMemWatchTrace()
	if err := rt.installMemoryPatternTrace(); err != nil {
		_ = emu.Close()
		return nil, err
	}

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
