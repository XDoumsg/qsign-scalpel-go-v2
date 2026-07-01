package session

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"qsign/internal/channel"
	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/exchange"
	"qsign/internal/profile"
	"qsign/internal/sign"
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
	pid        int
	ppid       int
	initSlices int
	preSlices  int
	postSlices int
	trace      *tracejson.Sink
	idleTTL    time.Duration
	maxAgeTTL  time.Duration
	maxSession int

	mu            sync.Mutex
	sessions      map[key][]*sessionEntry
	next          map[key]int
	envByUIN      map[int64]env.Data
	creating      map[key]*createCall
	replacing     map[key]*sessionReplacement
	rotationGate  chan struct{}
	stopReaper    chan struct{}
	reaperDone    chan struct{}
	reaperStopped bool

	newSession func(context.Context, Options) (*Session, error)
}

type sessionEntry struct {
	session  *Session
	lastUsed time.Time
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

type Status struct {
	Total                    int          `json:"total"`
	MaxSessionCount          int          `json:"max_session_count"`
	IdleTimeoutSeconds       int64        `json:"session_idle_timeout_seconds"`
	MaxAgeSeconds            int64        `json:"session_max_age_seconds"`
	ShareToken               bool         `json:"share_token"`
	RotationConcurrencyLimit int          `json:"session_rotation_concurrency_limit"`
	CreatingPools            int          `json:"creating_pools"`
	ReplacingPools           int          `json:"replacing_pools"`
	RegisteredUINCount       int          `json:"registered_uin_count"`
	Pools                    []PoolStatus `json:"pools"`
}

type PoolStatus struct {
	UIN          int64           `json:"uin"`
	AndroidID    string          `json:"android_id,omitempty"`
	GUID         string          `json:"guid,omitempty"`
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
	Index               int    `json:"index"`
	UIN                 int64  `json:"uin"`
	Version             string `json:"version"`
	Busy                bool   `json:"busy"`
	Closed              bool   `json:"closed"`
	LastUsedUnix        int64  `json:"last_used_unix,omitempty"`
	IdleForSeconds      int64  `json:"idle_for_seconds"`
	ExpiresIdleInSecond int64  `json:"expires_idle_in_seconds,omitempty"`
	ExpiresAgeInSeconds int64  `json:"expires_age_in_seconds,omitempty"`
}

func makeRotationGate(limit int) chan struct{} {
	if limit <= 0 {
		limit = 1
	}
	return make(chan struct{}, limit)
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
	PID        int
	PPID       int
	InitSlices int
	PreSlices  int
	PostSlices int
	Trace      *tracejson.Sink
}

func NewManager(opts ManagerOptions) (*Manager, error) {
	if opts.Config == nil {
		return nil, fmt.Errorf("manager config is required")
	}
	m := &Manager{
		repoRoot:     opts.RepoRoot,
		cfg:          opts.Config,
		engine:       opts.Engine,
		verbose:      opts.Verbose,
		epoch:        opts.Epoch,
		randomSeed:   opts.RandomSeed,
		uid:          opts.UID,
		pid:          opts.PID,
		ppid:         opts.PPID,
		initSlices:   opts.InitSlices,
		preSlices:    opts.PreSlices,
		postSlices:   opts.PostSlices,
		trace:        opts.Trace,
		idleTTL:      time.Duration(opts.Config.SessionIdleTimeoutSeconds) * time.Second,
		maxAgeTTL:    time.Duration(opts.Config.SessionMaxAgeSeconds) * time.Second,
		maxSession:   opts.Config.MaxSessionCount,
		sessions:     make(map[key][]*sessionEntry),
		next:         make(map[key]int),
		envByUIN:     make(map[int64]env.Data),
		creating:     make(map[key]*createCall),
		replacing:    make(map[key]*sessionReplacement),
		rotationGate: makeRotationGate(opts.Config.SessionRotationConcurrencyLimit),
		newSession:   New,
	}
	m.startReaper()
	return m, nil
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
	m.pruneClosedLocked(k)
	if sess := m.pickExpiredLocked(k, envData, protocol); sess != nil {
		m.mu.Unlock()
		if m.cfg.ShareToken {
			if err := sess.SetEnv(ctx, envData); err != nil {
				return nil, err
			}
		}
		return sess, nil
	}
	if list := m.sessions[k]; len(list) > 0 {
		sess := m.pickLocked(k, list)
		m.mu.Unlock()
		if m.cfg.ShareToken {
			if err := sess.SetEnv(ctx, envData); err != nil {
				return nil, err
			}
		}
		return sess, nil
	}
	if call := m.creating[k]; call != nil {
		m.mu.Unlock()
		select {
		case <-call.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if call.err != nil {
			return nil, call.err
		}
		return m.Get(ctx, envData, version)
	}
	call := &createCall{done: make(chan struct{})}
	m.creating[k] = call
	m.mu.Unlock()

	target := 1
	if m.cfg.ShareToken && protocol.Count > 1 {
		target = protocol.Count
	}
	if err := m.ensureSessionCapacity(target); err != nil {
		m.finishCreate(k, call, nil, err)
		return nil, err
	}
	created, err := m.createSessions(ctx, envData, protocol, target)
	if err != nil {
		m.finishCreate(k, call, nil, err)
		return nil, err
	}

	m.mu.Lock()
	if list := m.sessions[k]; len(list) > 0 {
		delete(m.creating, k)
		for _, candidate := range created {
			_ = candidate.Close()
		}
		existing := m.pickLocked(k, list)
		m.mu.Unlock()
		call.sessions = sessionsFromEntries(list)
		close(call.done)
		if m.cfg.ShareToken {
			if err := existing.SetEnv(ctx, envData); err != nil {
				return nil, err
			}
		}
		return existing, nil
	}
	m.sessions[k] = entriesForSessions(created, time.Now())
	delete(m.creating, k)
	if m.cfg.ShareToken {
		m.next[k] = 1 % len(created)
	}
	m.mu.Unlock()
	call.sessions = created
	close(call.done)
	return created[0], nil
}

func (m *Manager) AddWorker(ctx context.Context, version string, count int) (int, error) {
	if m == nil {
		return 0, fmt.Errorf("manager is nil")
	}
	if count < 1 {
		return 0, fmt.Errorf("worker count must be positive")
	}
	protocol, err := m.protocol(version)
	if err != nil {
		return 0, err
	}
	k := key{Version: protocol.Version}
	if err := m.ensureSessionCapacity(count); err != nil {
		return 0, err
	}
	envData := m.workerEnv(protocol)
	created, err := m.createSessions(ctx, envData, protocol, count)
	if err != nil {
		return 0, err
	}
	if err := m.warmSessions(ctx, created, protocol); err != nil {
		for _, sess := range created {
			_ = sess.Close()
		}
		return 0, err
	}
	m.mu.Lock()
	entries := entriesForSessions(created, time.Now())
	m.sessions[k] = append(m.sessions[k], entries...)
	total := len(m.sessions[k])
	if _, ok := m.next[k]; !ok && total > 0 {
		m.next[k] = 0
	}
	m.mu.Unlock()
	return total, nil
}

func (m *Manager) Init(ctx context.Context, version string) (int, error) {
	protocol, err := m.protocol(version)
	if err != nil {
		return 0, err
	}
	k := key{Version: protocol.Version}
	m.mu.Lock()
	sessions := sessionsFromEntries(m.sessions[k])
	m.mu.Unlock()
	if len(sessions) == 0 {
		total, err := m.AddWorker(ctx, protocol.Version, maxInt(protocol.Count, 1))
		if err != nil {
			return 0, err
		}
		m.mu.Lock()
		sessions = sessionsFromEntries(m.sessions[k])
		m.mu.Unlock()
		_ = total
	}
	if err := m.warmSessions(ctx, sessions, protocol); err != nil {
		for _, sess := range sessions {
			_ = sess.Close()
		}
		return len(sessions), err
	}
	return len(sessions), nil
}

func (m *Manager) warmSessions(ctx context.Context, sessions []*Session, protocol config.Protocol) error {
	if len(sessions) == 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	errs := make(chan error, len(sessions))
	var wg sync.WaitGroup
	for _, sess := range sessions {
		sess := sess
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := m.warmSession(ctx, sess, protocol); err != nil {
				errs <- err
				cancel()
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (m *Manager) warmSession(ctx context.Context, sess *Session, protocol config.Protocol) error {
	if sess == nil {
		return nil
	}
	if _, err := sess.Sign(ctx, signRequestForInit(protocol)); err != nil {
		return err
	}
	handled, err := m.processInitCallbacks(ctx, sess)
	if err != nil {
		return err
	}
	if handled {
		_, err = sess.Sign(ctx, signRequestForInit(protocol))
	}
	return err
}

func (m *Manager) WorkerCount(version string) (int, error) {
	protocol, err := m.protocol(version)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions[key{Version: protocol.Version}]), nil
}

func (m *Manager) Status() Status {
	if m == nil {
		return Status{}
	}
	now := time.Now()
	st := Status{
		MaxSessionCount:          m.maxSession,
		IdleTimeoutSeconds:       int64(m.idleTTL / time.Second),
		MaxAgeSeconds:            int64(m.maxAgeTTL / time.Second),
		RotationConcurrencyLimit: cap(m.rotationGate),
	}
	if m.cfg != nil {
		st.ShareToken = m.cfg.ShareToken
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st.Total = m.totalSessionCountLocked()
	st.CreatingPools = len(m.creating)
	st.ReplacingPools = len(m.replacing)
	st.RegisteredUINCount = len(m.envByUIN)
	st.Pools = make([]PoolStatus, 0, len(m.sessions))
	for k, entries := range m.sessions {
		pool := PoolStatus{
			UIN:       k.UIN,
			AndroidID: k.AndroidID,
			GUID:      k.GUID,
			Version:   k.Version,
			Count:     len(entries),
			Replacing: m.replacing[k] != nil,
			NextIndex: m.next[k],
			Sessions:  make([]SessionStatus, 0, len(entries)),
		}
		for i, entry := range entries {
			ss := SessionStatus{Index: i, UIN: k.UIN, Version: k.Version}
			if entry != nil {
				if !entry.lastUsed.IsZero() {
					ss.LastUsedUnix = entry.lastUsed.Unix()
					idleFor := now.Sub(entry.lastUsed)
					if idleFor > 0 {
						ss.IdleForSeconds = int64(idleFor / time.Second)
					}
					if pool.LastUsedUnix == 0 || entry.lastUsed.Unix() > pool.LastUsedUnix {
						pool.LastUsedUnix = entry.lastUsed.Unix()
					}
					if m.idleTTL > 0 {
						ss.ExpiresIdleInSecond = remainingSeconds(m.idleTTL - idleFor)
					}
					if m.maxAgeTTL > 0 {
						ss.ExpiresAgeInSeconds = remainingSeconds(m.maxAgeTTL - idleFor)
					}
				}
				if entry.session != nil {
					ss.Busy = entry.session.IsBusy()
					ss.Closed = entry.session.IsClosed()
					if ss.UIN == 0 {
						ss.UIN = entry.session.Env.UIN
					}
					if ss.Version == "" {
						ss.Version = entry.session.Env.Protocol.Version
					}
				} else {
					ss.Closed = true
				}
			} else {
				ss.Closed = true
			}
			switch {
			case ss.Closed:
				pool.Closed++
			case ss.Busy:
				pool.Busy++
			default:
				pool.Idle++
			}
			pool.Sessions = append(pool.Sessions, ss)
		}
		st.Pools = append(st.Pools, pool)
	}
	return st
}

func remainingSeconds(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return int64(d / time.Second)
}

func (m *Manager) finishCreate(k key, call *createCall, sessions []*Session, err error) {
	m.mu.Lock()
	if m.creating[k] == call {
		delete(m.creating, k)
	}
	m.mu.Unlock()
	call.sessions = sessions
	call.err = err
	close(call.done)
}

func (m *Manager) createSessions(ctx context.Context, envData env.Data, protocol config.Protocol, count int) ([]*Session, error) {
	if count < 1 {
		count = 1
	}
	envData.Protocol = protocol
	newSession := m.newSession
	if newSession == nil {
		newSession = New
	}
	if count == 1 {
		sess, err := newSession(ctx, m.sessionOptions(envData, protocol))
		if err != nil {
			return nil, err
		}
		return []*Session{sess}, nil
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	created := make([]*Session, count)
	errs := make(chan error, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			sess, err := newSession(ctx, m.sessionOptions(envData, protocol))
			if err != nil {
				errs <- err
				cancel()
				return
			}
			created[i] = sess
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			for _, candidate := range created {
				if candidate != nil {
					_ = candidate.Close()
				}
			}
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		for _, candidate := range created {
			if candidate != nil {
				_ = candidate.Close()
			}
		}
		return nil, err
	}
	return created, nil
}

func (m *Manager) sessionOptions(envData env.Data, protocol config.Protocol) Options {
	runtimeUID := m.uid
	if runtimeUID <= 0 {
		runtimeUID = profile.RuntimeUID(m.epoch, 0)
	}
	envData.Protocol = protocol
	return Options{
		RepoRoot:   m.repoRoot,
		Config:     m.cfg,
		Protocol:   protocol,
		Env:        envData,
		Engine:     m.engine,
		Verbose:    m.verbose,
		Epoch:      m.epoch,
		RandomSeed: m.randomSeed,
		UID:        runtimeUID,
		PID:        m.pid,
		PPID:       m.ppid,
		InitSlices: m.initSlices,
		PreSlices:  m.preSlices,
		PostSlices: m.postSlices,
		Trace:      m.trace,
	}
}

func (m *Manager) protocol(version string) (config.Protocol, error) {
	if m == nil {
		return config.Protocol{}, fmt.Errorf("manager is nil")
	}
	if version == "" {
		version = m.cfg.InitVersion
	}
	protocol, err := m.cfg.MustProtocol(version)
	if err != nil {
		return config.Protocol{}, fmt.Errorf("%w: %s", ErrInvalidVersion, version)
	}
	return protocol, nil
}

func (m *Manager) workerEnv(protocol config.Protocol) env.Data {
	return env.Data{
		UIN:       0,
		AndroidID: "worker-" + protocol.Version,
		GUID:      "worker-" + protocol.Version,
		Protocol:  protocol,
	}
}

func entriesForSessions(sessions []*Session, lastUsed time.Time) []*sessionEntry {
	entries := make([]*sessionEntry, 0, len(sessions))
	for _, sess := range sessions {
		if sess != nil {
			entries = append(entries, &sessionEntry{session: sess, lastUsed: lastUsed})
		}
	}
	return entries
}

func sessionsFromEntries(entries []*sessionEntry) []*Session {
	sessions := make([]*Session, 0, len(entries))
	for _, entry := range entries {
		if entry != nil && entry.session != nil {
			sessions = append(sessions, entry.session)
		}
	}
	return sessions
}

func (m *Manager) pickLocked(k key, list []*sessionEntry) *Session {
	index := 0
	if m.cfg != nil && m.cfg.ShareToken {
		index = m.next[k] % len(list)
		m.next[k] = (index + 1) % len(list)
	}
	list[index].lastUsed = time.Now()
	return list[index].session
}

func (m *Manager) pruneClosedLocked(k key) {
	list := m.sessions[k]
	if len(list) == 0 {
		return
	}
	kept := list[:0]
	for _, entry := range list {
		if entry == nil || entry.session == nil || entry.session.IsClosed() {
			continue
		}
		kept = append(kept, entry)
	}
	if len(kept) == 0 {
		delete(m.sessions, k)
		delete(m.next, k)
		delete(m.replacing, k)
		m.deleteEnvForKeyLocked(k)
		return
	}
	m.sessions[k] = kept
	if m.next[k] >= len(kept) {
		m.next[k] = 0
	}
}

func (m *Manager) pickExpiredLocked(k key, envData env.Data, protocol config.Protocol) *Session {
	if m == nil || m.maxAgeTTL <= 0 {
		return nil
	}
	list := m.sessions[k]
	if len(list) == 0 {
		return nil
	}
	if repl := m.replacing[k]; repl != nil {
		for _, entry := range list {
			if entry != nil && entry.session != nil && time.Since(entry.lastUsed) >= m.maxAgeTTL {
				entry.lastUsed = time.Now()
				return entry.session
			}
		}
		return nil
	}
	now := time.Now()
	for i, entry := range list {
		if entry == nil || entry.session == nil {
			continue
		}
		if now.Sub(entry.lastUsed) < m.maxAgeTTL {
			continue
		}
		entry.lastUsed = now
		m.replacing[k] = &sessionReplacement{
			done:  make(chan struct{}),
			index: i,
			old:   entry.session,
		}
		go m.replaceExpiredSession(k, envData, protocol, m.replacing[k])
		return entry.session
	}
	return nil
}

func (m *Manager) replaceExpiredSession(k key, envData env.Data, protocol config.Protocol, repl *sessionReplacement) {
	defer close(repl.done)
	if m.rotationGate != nil {
		m.rotationGate <- struct{}{}
		defer func() { <-m.rotationGate }()
	}
	newSession, err := m.newSession(context.Background(), m.sessionOptions(envData, protocol))
	if err != nil {
		m.mu.Lock()
		if m.replacing[k] == repl {
			delete(m.replacing, k)
		}
		m.mu.Unlock()
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.replacing[k] != repl {
		_ = newSession.Close()
		return
	}
	defer delete(m.replacing, k)
	list := m.sessions[k]
	if repl.index < 0 || repl.index >= len(list) {
		_ = newSession.Close()
		return
	}
	entry := list[repl.index]
	if entry == nil || entry.session != repl.old {
		_ = newSession.Close()
		return
	}
	oldSession := entry.session
	entry.session = newSession
	entry.lastUsed = time.Now()
	list[repl.index] = entry
	if m.next[k] >= len(list) {
		m.next[k] = 0
	}
	go func(sess *Session) {
		_ = sess.Close()
	}(oldSession)
}

func (m *Manager) totalSessionCountLocked() int {
	total := 0
	for _, list := range m.sessions {
		total += len(list)
	}
	return total
}

func (m *Manager) ensureSessionCapacity(needed int) error {
	if m == nil || m.maxSession <= 0 || needed <= 0 {
		return nil
	}
	skipped := make(map[*Session]bool)
	for {
		m.mu.Lock()
		if m.totalSessionCountLocked()+needed <= m.maxSession {
			m.mu.Unlock()
			return nil
		}
		candidate, ok := m.popOldestSessionCandidateLocked(skipped)
		m.mu.Unlock()
		if !ok {
			return fmt.Errorf("session limit reached")
		}
		closed, err := candidate.entry.session.CloseIfIdle()
		if err != nil {
			return err
		}
		if closed {
			m.mu.Lock()
			m.cleanupEmptyKeyLocked(candidate.key)
			m.mu.Unlock()
			continue
		}
		skipped[candidate.entry.session] = true
		m.mu.Lock()
		m.restoreSessionCandidateLocked(candidate)
		m.mu.Unlock()
	}
}

func (m *Manager) popOldestSessionCandidateLocked(skipped map[*Session]bool) (*evictionCandidate, bool) {
	var (
		bestKey   key
		bestIndex = -1
		bestEntry *sessionEntry
	)
	for k, list := range m.sessions {
		if m.replacing[k] != nil {
			continue
		}
		for i, entry := range list {
			if entry == nil || entry.session == nil || entry.session.IsClosed() || skipped[entry.session] {
				continue
			}
			if bestEntry == nil || entry.lastUsed.Before(bestEntry.lastUsed) {
				bestKey = k
				bestIndex = i
				bestEntry = entry
			}
		}
	}
	if bestEntry == nil {
		return nil, false
	}
	list := m.sessions[bestKey]
	copy(list[bestIndex:], list[bestIndex+1:])
	list[len(list)-1] = nil
	list = list[:len(list)-1]
	if len(list) == 0 {
		delete(m.sessions, bestKey)
		delete(m.next, bestKey)
	} else {
		m.sessions[bestKey] = list
		next := m.next[bestKey]
		if next > bestIndex {
			next--
		}
		if next >= len(list) {
			next = 0
		}
		m.next[bestKey] = next
	}
	return &evictionCandidate{key: bestKey, index: bestIndex, entry: bestEntry}, true
}

func (m *Manager) restoreSessionCandidateLocked(candidate *evictionCandidate) {
	if candidate == nil || candidate.entry == nil || candidate.entry.session == nil || candidate.entry.session.IsClosed() {
		if candidate != nil {
			m.cleanupEmptyKeyLocked(candidate.key)
		}
		return
	}
	list := m.sessions[candidate.key]
	index := candidate.index
	if index < 0 || index > len(list) {
		index = len(list)
	}
	list = append(list, nil)
	copy(list[index+1:], list[index:])
	list[index] = candidate.entry
	m.sessions[candidate.key] = list
	if _, ok := m.next[candidate.key]; !ok {
		m.next[candidate.key] = 0
	} else if m.next[candidate.key] > index {
		m.next[candidate.key]++
	}
}

func (m *Manager) cleanupEmptyKeyLocked(k key) {
	if len(m.sessions[k]) > 0 {
		return
	}
	delete(m.sessions, k)
	delete(m.next, k)
	delete(m.replacing, k)
	m.deleteEnvForKeyLocked(k)
}

func signRequestForInit(protocol config.Protocol) sign.Request {
	return sign.Request{
		Qua:    protocol.Qua,
		Cmd:    "wtlogin.login",
		Buffer: nil,
		Seq:    1,
		UIN:    "0",
	}
}

func (m *Manager) processInitCallbacks(ctx context.Context, sess *Session) (bool, error) {
	packets := sess.Packets()
	ecdhPackets := filterECDHPackets(packets)
	if len(ecdhPackets) == 0 {
		return false, nil
	}
	sess.SetPackets(removeECDHPackets(packets))
	client := sess.ExchangeClient(exchange.ClientOptions{})
	defer client.Disconnect()
	handled := false
	for _, packet := range ecdhPackets {
		body, err := hex.DecodeString(packet.DataHex)
		if err != nil {
			return handled, err
		}
		resp, err := client.Send(ctx, packet.Cmd, body)
		if err != nil {
			return handled, err
		}
		if err := sess.OnNativeReceive(ctx, resp.Command, resp.Response, packet.CallbackID); err != nil {
			return handled, err
		}
		handled = true
	}
	return handled, nil
}

func filterECDHPackets(packets []channel.SsoPacket) []channel.SsoPacket {
	out := make([]channel.SsoPacket, 0, len(packets))
	for _, packet := range packets {
		if isECDHPacket(packet.Cmd) {
			out = append(out, packet)
		}
	}
	return out
}

func removeECDHPackets(packets []channel.SsoPacket) []channel.SsoPacket {
	out := make([]channel.SsoPacket, 0, len(packets))
	for _, packet := range packets {
		if !isECDHPacket(packet.Cmd) {
			out = append(out, packet)
		}
	}
	return out
}

func isECDHPacket(cmd string) bool {
	return cmd == "trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Establish" ||
		cmd == "trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey"
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func (m *Manager) startReaper() {
	if m == nil || m.idleTTL <= 0 {
		return
	}
	interval := m.idleTTL / 2
	if interval < time.Second {
		interval = time.Second
	}
	m.stopReaper = make(chan struct{})
	m.reaperDone = make(chan struct{})
	go m.reapIdleLoop(interval)
}

func (m *Manager) reapIdleLoop(interval time.Duration) {
	defer close(m.reaperDone)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			m.reapIdle(time.Now())
		case <-m.stopReaper:
			return
		}
	}
}

func (m *Manager) reapIdle(now time.Time) int {
	if m == nil || m.idleTTL <= 0 {
		return 0
	}
	var expired []*Session
	m.mu.Lock()
	for k, list := range m.sessions {
		kept := list[:0]
		for _, entry := range list {
			if entry == nil || entry.session == nil {
				continue
			}
			if now.Sub(entry.lastUsed) >= m.idleTTL {
				expired = append(expired, entry.session)
				continue
			}
			kept = append(kept, entry)
		}
		if len(kept) == 0 {
			delete(m.sessions, k)
			delete(m.next, k)
			m.deleteEnvForKeyLocked(k)
			continue
		}
		m.sessions[k] = kept
		if m.next[k] >= len(kept) {
			m.next[k] = 0
		}
	}
	m.mu.Unlock()

	for _, sess := range expired {
		_ = sess.Close()
	}
	return len(expired)
}

func (m *Manager) deleteEnvForKeyLocked(k key) {
	if m == nil || k.UIN == 0 {
		return
	}
	delete(m.envByUIN, k.UIN)
}

func (m *Manager) stopReaperLocked() (chan struct{}, chan struct{}, bool) {
	if m == nil || m.stopReaper == nil || m.reaperDone == nil || m.reaperStopped {
		return nil, nil, false
	}
	m.reaperStopped = true
	return m.stopReaper, m.reaperDone, true
}

func (m *Manager) CloseUIN(uin int64) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	delete(m.envByUIN, uin)
	var sessions []*Session
	for k, list := range m.sessions {
		if k.UIN == uin {
			sessions = append(sessions, sessionsFromEntries(list)...)
			delete(m.sessions, k)
			delete(m.next, k)
			delete(m.replacing, k)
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
	m.sessions = make(map[key][]*sessionEntry)
	m.next = make(map[key]int)
	m.envByUIN = make(map[int64]env.Data)
	m.replacing = make(map[key]*sessionReplacement)
	m.rotationGate = nil
	stop, done, shouldWait := m.stopReaperLocked()
	m.mu.Unlock()
	if shouldWait {
		close(stop)
		<-done
	}

	var firstErr error
	for _, list := range sessions {
		for _, sess := range sessionsFromEntries(list) {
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
		if envData.UIN == 0 {
			return k
		}
		k.UIN = envData.UIN
		return k
	}
	k.UIN = envData.UIN
	k.AndroidID = envData.AndroidID
	k.GUID = envData.GUID
	return k
}
