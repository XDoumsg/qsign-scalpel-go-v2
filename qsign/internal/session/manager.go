package session

import (
	"context"
	"errors"
	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/tracejson"
	"sync"
	"time"
)

var (
	ErrSessionNotFound = errors.New("session not found")
	ErrMissingKey      = errors.New("missing androidId or guid")
	ErrInvalidVersion  = errors.New("invalid version")
)

type Manager struct {
	repoRoot   string
	cfg        *config.Config
	engine     string
	verbose    bool
	epoch      int64
	randomSeed string
	uid        int32
	pid        int
	ppid       int
	initSlices int
	preSlices  int
	postSlices int
	trace      *tracejson.Sink
	idleTTL    time.Duration
	maxAgeTTL  time.Duration
	maxSession int

	mu              sync.Mutex
	sessions        map[key][]*sessionEntry
	next            map[key]int
	envByUIN        map[int64]env.Data
	creating        map[key]*createCall
	replacing       map[key]*sessionReplacement
	rotationGate    chan struct{}
	stopReaper      chan struct{}
	reaperDone      chan struct{}
	reaperStopped   bool
	prestart        map[string]*prestartPool
	prestartTTL     time.Duration
	stopPrestart    chan struct{}
	prestartDone    chan struct{}
	prestartStopped bool
	pendingSessions int

	lifecycleCtx    context.Context
	cancelLifecycle context.CancelFunc
	closing         bool
	closeDone       chan struct{}
	closeErr        error
	workers         sync.WaitGroup

	newSession func(context.Context, Options) (*Session, error)
}

type sessionEntry struct {
	session   *Session
	createdAt time.Time
	lastUsed  time.Time
	useCount  int64
}

type evictionCandidate struct {
	key   key
	index int
	entry *sessionEntry
}

type createCall struct {
	done     chan struct{}
	sessions []*Session
	err      error
}

type sessionReplacement struct {
	done  chan struct{}
	index int
	old   *Session
}

type prestartPool struct {
	version         string
	target          int
	ready           []*sessionEntry
	creating        int
	expired         int64
	failed          int64
	lastError       string
	lastSuccessUnix int64
}

type Status struct {
	Total                    int              `json:"total"`
	MaxSessionCount          int              `json:"max_session_count"`
	IdleTimeoutSeconds       int64            `json:"session_idle_timeout_seconds"`
	MaxAgeSeconds            int64            `json:"session_max_age_seconds"`
	ShareToken               bool             `json:"share_token"`
	RotationConcurrencyLimit int              `json:"session_rotation_concurrency_limit"`
	CreatingPools            int              `json:"creating_pools"`
	ReplacingPools           int              `json:"replacing_pools"`
	RegisteredUINCount       int              `json:"registered_uin_count"`
	Pools                    []PoolStatus     `json:"pools"`
	Prestart                 []PrestartStatus `json:"prestart,omitempty"`
}

type PrestartStatus struct {
	Version         string `json:"version"`
	Target          int    `json:"target"`
	Ready           int    `json:"ready"`
	Creating        int    `json:"creating"`
	Expired         int64  `json:"expired"`
	Failed          int64  `json:"failed"`
	LastError       string `json:"last_error,omitempty"`
	LastSuccessUnix int64  `json:"last_success_unix,omitempty"`
}

type PoolStatus struct {
	UIN          int64           `json:"uin"`
	AndroidID    string          `json:"android_id,omitempty"`
	GUID         string          `json:"guid,omitempty"`
	ClientIP     string          `json:"client_ip,omitempty"`
	Version      string          `json:"version"`
	Count        int             `json:"count"`
	Idle         int             `json:"idle"`
	Busy         int             `json:"busy"`
	Closed       int             `json:"closed"`
	Replacing    bool            `json:"replacing"`
	NextIndex    int             `json:"next_index"`
	LastUsedUnix int64           `json:"last_used_unix,omitempty"`
	Sessions     []SessionStatus `json:"sessions"`
}

type SessionStatus struct {
	WorkerPID           int    `json:"worker_pid,omitempty"`
	Index               int    `json:"index"`
	UIN                 int64  `json:"uin"`
	Version             string `json:"version"`
	Busy                bool   `json:"busy"`
	Closed              bool   `json:"closed"`
	CreatedAtUnix       int64  `json:"created_at_unix,omitempty"`
	OpenForSeconds      int64  `json:"open_for_seconds"`
	LastUsedUnix        int64  `json:"last_used_unix,omitempty"`
	IdleForSeconds      int64  `json:"idle_for_seconds"`
	LastCmd             string `json:"last_cmd,omitempty"`
	LastCode            int    `json:"last_code"`
	LastElapsedMS       int64  `json:"last_elapsed_ms"`
	LastExecutedUnix    int64  `json:"last_executed_unix,omitempty"`
	ExpiresIdleInSecond int64  `json:"expires_idle_in_seconds,omitempty"`
	ExpiresAgeInSeconds int64  `json:"expires_age_in_seconds,omitempty"`
	UseCount            int64  `json:"use_count"`
}

type key struct {
	UIN       int64
	AndroidID string
	GUID      string
	ClientIP  string
	Version   string
}

type ManagerOptions struct {
	RepoRoot   string
	Config     *config.Config
	Engine     string
	Verbose    bool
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
