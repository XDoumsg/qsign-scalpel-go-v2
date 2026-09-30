package session

import (
	"context"
	"errors"
	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/runtime"
	"qsign/internal/sign"
	"qsign/internal/tracejson"
	"strings"
	"sync/atomic"
	"time"
)

var ErrClosed = errors.New("session closed")

var (
	sessionBorrowTimeout = 60 * time.Second
	sessionWarmupTimeout = 60 * time.Second
	sessionTaskTimeout   = 60 * time.Second
)

type Options struct {
	RepoRoot   string
	Config     *config.Config
	Protocol   config.Protocol
	Env        env.Data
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

type Session struct {
	Env           env.Data
	Runtime       *runtime.QSecRuntime
	remote        *processRuntime
	signer        Signer
	serial        chan struct{}
	closed        atomic.Bool
	runtimeClosed atomic.Bool
	lastExec      atomic.Value
}

type Signer func(ctx context.Context, req sign.Request) (*sign.Result, error)

type ExecutionStatus struct {
	Cmd          string
	Code         int
	ElapsedMS    int64
	ExecutedUnix int64
}

func (s *Session) recordExecution(cmd string, started time.Time, err error) {
	if s == nil {
		return
	}
	code := 0
	if err != nil {
		code = 500
	}
	s.lastExec.Store(ExecutionStatus{
		Cmd:          cmd,
		Code:         code,
		ElapsedMS:    time.Since(started).Milliseconds(),
		ExecutedUnix: time.Now().Unix(),
	})
}

func (s *Session) LastExecution() (ExecutionStatus, bool) {
	if s == nil {
		return ExecutionStatus{}, false
	}
	value := s.lastExec.Load()
	if value == nil {
		return ExecutionStatus{}, false
	}
	status, ok := value.(ExecutionStatus)
	return status, ok
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}
