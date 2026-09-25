package runtime

import (
	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/emulator"
	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/tracejson"
	"sync"
	"sync/atomic"
)

type GlobalStore struct {
	mu     sync.RWMutex
	values map[string]any
}

type QSecRuntime struct {
	Emu     *emulator.Emulator
	VM      *dvm.VM
	Env     env.Data
	Config  *config.Config
	Global  *GlobalStore
	Module  *emulator.Module
	objects map[string]dvm.Ref
	verbose bool
	urandom *atomic.Bool
	trace   *tracejson.Sink
	slices  threadSlices
	pattern *memoryPatternTrace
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
