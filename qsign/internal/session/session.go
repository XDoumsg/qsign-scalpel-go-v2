package session

import (
	"context"
	"errors"
	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/runtime"
	"qsign/internal/sign"
	"qsign/internal/tracejson"
	"sync/atomic"
	"time"
)

var ErrClosed = errors.New("session closed")

var (
	sessionBorrowTimeout = 60 * time.Second
	sessionWarmupTimeout = 60 * time.Second
	sessionTaskTimeout   = 10 * time.Second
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
	signer        Signer
	serial        chan struct{}
	closed        atomic.Bool
	runtimeClosed atomic.Bool
}

type Signer func(ctx context.Context, req sign.Request) (*sign.Result, error)
