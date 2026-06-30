package session

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/profile"
	"qsign/internal/tracejson"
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
	trace      *tracejson.Sink

	mu       sync.Mutex
	sessions map[key][]*Session
	next     map[key]int
	envByUIN map[int64]env.Data

	newSession func(context.Context, Options) (*Session, error)
}

type key struct {
	UIN       int64
	AndroidID string
	GUID      string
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
	Trace      *tracejson.Sink
}

func NewManager(opts ManagerOptions) (*Manager, error) {
	if opts.Config == nil {
		return nil, fmt.Errorf("manager config is required")
	}
	return &Manager{
		repoRoot:   opts.RepoRoot,
		cfg:        opts.Config,
		engine:     opts.Engine,
		verbose:    opts.Verbose,
		epoch:      opts.Epoch,
		randomSeed: opts.RandomSeed,
		uid:        opts.UID,
		trace:      opts.Trace,
		sessions:   make(map[key][]*Session),
		next:       make(map[key]int),
		envByUIN:   make(map[int64]env.Data),
		newSession: New,
	}, nil
}

func (m *Manager) Contains(uin int64) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.envByUIN[uin]
	return ok
}

func (m *Manager) Register(ctx context.Context, envData env.Data, version string) (*Session, error) {
	if m == nil {
		return nil, fmt.Errorf("manager is nil")
	}
	if version == "" {
		version = envData.Version()
	}
	if version == "" {
		version = m.cfg.InitVersion
	}
	protocol, err := m.cfg.MustProtocol(version)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidVersion, version)
	}
	envData.Protocol = protocol

	m.mu.Lock()
	m.envByUIN[envData.UIN] = envData
	m.mu.Unlock()

	return m.Get(ctx, envData, protocol.Version)
}

func (m *Manager) Fetch(ctx context.Context, envData env.Data, version string) (*Session, error) {
	if m == nil {
		return nil, fmt.Errorf("manager is nil")
	}
	if version == "" {
		version = envData.Version()
	}
	if version == "" {
		version = m.cfg.InitVersion
	}

	m.mu.Lock()
	registered, ok := m.envByUIN[envData.UIN]
	m.mu.Unlock()
	if !ok {
		if !m.cfg.AutoRegister {
			return nil, ErrSessionNotFound
		}
		if envData.AndroidID == "" || envData.GUID == "" {
			return nil, ErrMissingKey
		}
		return m.Register(ctx, envData, version)
	}
	if envData.AndroidID != "" {
		registered.AndroidID = envData.AndroidID
	}
	if envData.GUID != "" {
		registered.GUID = envData.GUID
	}
	if envData.Qimei36 != "" {
		registered.Qimei36 = envData.Qimei36
	}
	m.mu.Lock()
	m.envByUIN[envData.UIN] = registered
	m.mu.Unlock()
	return m.Get(ctx, registered, version)
}

func (m *Manager) Get(ctx context.Context, envData env.Data, version string) (*Session, error) {
	if m == nil {
		return nil, fmt.Errorf("manager is nil")
	}
	if version == "" {
		version = envData.Version()
	}
	protocol, err := m.cfg.MustProtocol(version)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidVersion, version)
	}
	envData.Protocol = protocol
	k := m.sessionKey(envData, protocol)

	m.mu.Lock()
	if list := m.sessions[k]; len(list) > 0 {
		index := 0
		if m.cfg.ShareToken {
			index = m.next[k] % len(list)
			m.next[k] = (index + 1) % len(list)
		}
		sess := list[index]
		m.mu.Unlock()
		if m.cfg.ShareToken {
			if err := sess.SetEnv(ctx, envData); err != nil {
				return nil, err
			}
		}
		return sess, nil
	}
	m.mu.Unlock()

	newSession := m.newSession
	if newSession == nil {
		newSession = New
	}
	runtimeUID := m.uid
	if runtimeUID <= 0 {
		runtimeUID = profile.RuntimeUID(m.epoch, 0)
	}
	sess, err := newSession(ctx, Options{
		RepoRoot:   m.repoRoot,
		Config:     m.cfg,
		Protocol:   protocol,
		Env:        envData,
		Engine:     m.engine,
		Verbose:    m.verbose,
		Epoch:      m.epoch,
		RandomSeed: m.randomSeed,
		UID:        runtimeUID,
		Trace:      m.trace,
	})
	if err != nil {
		return nil, err
	}
	created := []*Session{sess}
	if m.cfg.ShareToken {
		target := protocol.Count
		if target < 1 {
			target = 1
		}
		for len(created) < target {
			extra, err := newSession(ctx, Options{
				RepoRoot:   m.repoRoot,
				Config:     m.cfg,
				Protocol:   protocol,
				Env:        envData,
				Engine:     m.engine,
				Verbose:    m.verbose,
				Epoch:      m.epoch,
				RandomSeed: m.randomSeed,
				UID:        runtimeUID,
				Trace:      m.trace,
			})
			if err != nil {
				for _, candidate := range created {
					_ = candidate.Close()
				}
				return nil, err
			}
			created = append(created, extra)
		}
	}

	m.mu.Lock()
	if list := m.sessions[k]; len(list) > 0 {
		for _, candidate := range created {
			_ = candidate.Close()
		}
		index := 0
		if m.cfg.ShareToken {
			index = m.next[k] % len(list)
			m.next[k] = (index + 1) % len(list)
		}
		existing := list[index]
		m.mu.Unlock()
		if m.cfg.ShareToken {
			if err := existing.SetEnv(ctx, envData); err != nil {
				return nil, err
			}
		}
		return existing, nil
	}
	m.sessions[k] = created
	if m.cfg.ShareToken {
		m.next[k] = 1 % len(created)
	}
	m.mu.Unlock()
	return sess, nil
}

func (m *Manager) CloseUIN(uin int64) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	delete(m.envByUIN, uin)
	if m.cfg != nil && m.cfg.ShareToken {
		m.mu.Unlock()
		return nil
	}
	var sessions []*Session
	for k, list := range m.sessions {
		if k.UIN == uin {
			sessions = append(sessions, list...)
			delete(m.sessions, k)
			delete(m.next, k)
		}
	}
	m.mu.Unlock()

	var firstErr error
	for _, sess := range sessions {
		if err := sess.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	sessions := m.sessions
	m.sessions = make(map[key][]*Session)
	m.next = make(map[key]int)
	m.envByUIN = make(map[int64]env.Data)
	m.mu.Unlock()

	var firstErr error
	for _, list := range sessions {
		for _, sess := range list {
			if err := sess.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (m *Manager) sessionKey(envData env.Data, protocol config.Protocol) key {
	k := key{Version: protocol.Version}
	if m != nil && m.cfg != nil && m.cfg.ShareToken {
		return k
	}
	k.UIN = envData.UIN
	k.AndroidID = envData.AndroidID
	k.GUID = envData.GUID
	return k
}
