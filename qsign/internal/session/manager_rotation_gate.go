package session

import (
	"context"
	"fmt"
	"qsign/internal/config"
	"qsign/internal/env"
	"sort"
	"sync"
	"time"
)

func makeRotationGate(limit int) chan struct{} {
	if limit <= 0 {
		limit = 1
	}
	return make(chan struct{}, limit)
}

func NewManager(opts ManagerOptions) (*Manager, error) {
	if opts.Config == nil {
		return nil, fmt.Errorf("manager config is required")
	}
	lifetime, cancel := context.WithCancel(context.Background())
	m := &Manager{
		lifecycleCtx: lifetime, cancelLifecycle: cancel, closeDone: make(chan struct{}),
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
		prestart:     make(map[string]*prestartPool),
		rotationGate: makeRotationGate(opts.Config.SessionRotationConcurrencyLimit),
		newSession:   New,
	}
	m.startReaper()
	m.startPrestart()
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
	if m.closing {
		m.mu.Unlock()
		return nil, ErrClosed
	}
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
	if envData.UIN == 0 {
		if !m.cfg.AutoRegister {
			return nil, ErrSessionNotFound
		}
		if envData.AndroidID == "" || envData.GUID == "" {
			return nil, ErrMissingKey
		}
		return m.Get(ctx, envData, version)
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
	if envData.ClientIP != "" {
		registered.ClientIP = envData.ClientIP
	}
	m.mu.Lock()
	if m.closing {
		m.mu.Unlock()
		return nil, ErrClosed
	}
	m.envByUIN[envData.UIN] = registered
	m.mu.Unlock()
	return m.Get(ctx, registered, version)
}

func (m *Manager) Get(ctx context.Context, envData env.Data, version string) (*Session, error) {
	if m == nil {
		return nil, fmt.Errorf("manager is nil")
	}
	ctx, finish, err := m.beginOperation(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	if version == "" {
		version = envData.Version()
	}
	protocol, err := m.cfg.MustProtocol(version)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidVersion, version)
	}
	envData.Protocol = protocol
	k := m.sessionKey(envData, protocol)
	if useHypervisorWorker(m.engine) {
		return m.getSticky(ctx, envData, protocol, k)
	}

	m.mu.Lock()
	if m.closing {
		m.mu.Unlock()
		return nil, ErrClosed
	}
	m.pruneClosedLocked(k)
	if sess := m.pickExpiredLocked(k, envData, protocol); sess != nil {
		m.mu.Unlock()
		if m.sharedPool() {
			if err := sess.SetEnv(ctx, envData); err != nil {
				return nil, err
			}
		}
		return sess, nil
	}
	if list := m.sessions[k]; len(list) > 0 {
		sess := m.pickLocked(k, list)
		m.mu.Unlock()
		if m.sharedPool() {
			if err := sess.SetEnv(ctx, envData); err != nil {
				return nil, err
			}
		}
		return sess, nil
	}
	if !useHypervisorWorker(m.engine) && (m.maxSession <= 0 || m.totalSessionCountLocked() < m.maxSession) {
		if sess := m.popPrestartLocked(protocol.Version); sess != nil {
			now := time.Now()
			m.sessions[k] = []*sessionEntry{{session: sess, createdAt: now, lastUsed: now, useCount: 1}}
			m.next[k] = 0
			m.mu.Unlock()
			if err := sess.SetEnv(ctx, envData); err != nil {
				_ = sess.Close()
				m.mu.Lock()
				if list := m.sessions[k]; len(list) == 1 && list[0].session == sess {
					delete(m.sessions, k)
					delete(m.next, k)
				}
				m.recordPrestartFailureLocked(protocol.Version, err)
				m.mu.Unlock()
				m.requestPrestartFill(protocol.Version)
				m.mu.Lock()
			} else {
				m.requestPrestartFill(protocol.Version)
				return sess, nil
			}
		}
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
	if m.sharedPool() && protocol.Count > 1 {
		target = protocol.Count
	}
	if err := m.ensureSessionCapacity(target); err != nil {
		m.finishCreate(k, call, nil, err)
		return nil, err
	}
	created, err := m.createSessions(ctx, envData, protocol, target)
	if err != nil {
		m.releaseSessionCapacity(target)
		m.finishCreate(k, call, nil, err)
		return nil, err
	}

	m.mu.Lock()
	m.releaseSessionCapacityLocked(target)
	if m.closing {
		m.mu.Unlock()
		for _, candidate := range created {
			_ = candidate.Close()
		}
		m.finishCreate(k, call, nil, ErrClosed)
		return nil, ErrClosed
	}
	if list := m.sessions[k]; len(list) > 0 {
		delete(m.creating, k)
		for _, candidate := range created {
			_ = candidate.Close()
		}
		existing := m.pickLocked(k, list)
		m.mu.Unlock()
		call.sessions = sessionsFromEntries(list)
		close(call.done)
		if m.sharedPool() {
			if err := existing.SetEnv(ctx, envData); err != nil {
				return nil, err
			}
		}
		return existing, nil
	}
	m.sessions[k] = entriesForSessions(created, time.Now())
	delete(m.creating, k)
	if m.sharedPool() {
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
	ctx, finish, err := m.beginOperation(ctx)
	if err != nil {
		return 0, err
	}
	defer finish()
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
		m.releaseSessionCapacity(count)
		return 0, err
	}
	if err := m.warmSessions(ctx, created, protocol); err != nil {
		for _, sess := range created {
			_ = sess.Close()
		}
		m.releaseSessionCapacity(count)
		return 0, err
	}
	m.mu.Lock()
	m.releaseSessionCapacityLocked(count)
	if m.closing {
		m.mu.Unlock()
		for _, sess := range created {
			_ = sess.Close()
		}
		return 0, ErrClosed
	}
	entries := entriesForSessions(created, time.Now())
	if useHypervisorWorker(m.engine) {
		pool := m.prestart[protocol.Version]
		if pool == nil {
			pool = &prestartPool{version: protocol.Version}
			m.prestart[protocol.Version] = pool
		}
		pool.ready = append(pool.ready, entries...)
		total := len(pool.ready)
		m.mu.Unlock()
		return total, nil
	}
	m.sessions[k] = append(m.sessions[k], entries...)
	total := len(m.sessions[k])
	if _, ok := m.next[k]; !ok && total > 0 {
		m.next[k] = 0
	}
	m.mu.Unlock()
	return total, nil
}

func (m *Manager) Init(ctx context.Context, version string) (int, error) {
	if m != nil && useHypervisorWorker(m.engine) {
		protocol, err := m.protocol(version)
		if err != nil {
			return 0, err
		}
		count, err := m.WorkerCount(protocol.Version)
		if err != nil || count > 0 {
			return count, err
		}
		return m.AddWorker(ctx, protocol.Version, maxInt(protocol.Count, 1))
	}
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
	if useHypervisorWorker(m.engine) {
		count := 0
		for k, list := range m.sessions {
			if k.Version == protocol.Version {
				count += len(list)
			}
		}
		if pool := m.prestart[protocol.Version]; pool != nil {
			count += len(pool.ready)
		}
		return count, nil
	}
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
		st.ShareToken = m.sharedPool()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st.Total = m.totalSessionCountLocked()
	st.CreatingPools = len(m.creating)
	st.ReplacingPools = len(m.replacing)
	st.RegisteredUINCount = len(m.envByUIN)
	st.Prestart = m.prestartStatusesLocked()
	st.Pools = make([]PoolStatus, 0, len(m.sessions))
	keys := make([]key, 0, len(m.sessions))
	for k := range m.sessions {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.UIN != b.UIN {
			return a.UIN < b.UIN
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		if a.AndroidID != b.AndroidID {
			return a.AndroidID < b.AndroidID
		}
		if a.ClientIP != b.ClientIP {
			return a.ClientIP < b.ClientIP
		}
		return a.GUID < b.GUID
	})
	for _, k := range keys {
		entries := m.sessions[k]
		pool := PoolStatus{
			UIN:       k.UIN,
			AndroidID: k.AndroidID,
			GUID:      k.GUID,
			ClientIP:  k.ClientIP,
			Version:   k.Version,
			Count:     len(entries),
			Replacing: m.replacing[k] != nil,
			NextIndex: m.next[k],
			Sessions:  make([]SessionStatus, 0, len(entries)),
		}
		for _, entry := range entries {
			ss := SessionStatus{UIN: k.UIN, Version: k.Version}
			if entry != nil {
				if !entry.createdAt.IsZero() {
					ss.CreatedAtUnix = entry.createdAt.Unix()
					openFor := now.Sub(entry.createdAt)
					if openFor > 0 {
						ss.OpenForSeconds = int64(openFor / time.Second)
					}
				}
				ss.UseCount = entry.useCount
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
						ageFor := now.Sub(entry.createdAt)
						ss.ExpiresAgeInSeconds = remainingSeconds(m.maxAgeTTL - ageFor)
					}
				}
				if entry.session != nil {
					ss.WorkerPID = entry.session.WorkerPID()
					ss.Busy = entry.session.IsBusy()
					ss.Closed = entry.session.IsClosed()
					if exec, ok := entry.session.LastExecution(); ok {
						ss.LastCmd = exec.Cmd
						ss.LastCode = exec.Code
						ss.LastElapsedMS = exec.ElapsedMS
						ss.LastExecutedUnix = exec.ExecutedUnix
					}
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
		sort.SliceStable(pool.Sessions, func(i, j int) bool {
			if pool.Sessions[i].UseCount != pool.Sessions[j].UseCount {
				return pool.Sessions[i].UseCount > pool.Sessions[j].UseCount
			}
			return pool.Sessions[i].OpenForSeconds > pool.Sessions[j].OpenForSeconds
		})
		st.Pools = append(st.Pools, pool)
	}
	sort.SliceStable(st.Pools, func(i, j int) bool {
		left := poolUseCount(st.Pools[i])
		right := poolUseCount(st.Pools[j])
		if left != right {
			return left > right
		}
		if st.Pools[i].UIN != st.Pools[j].UIN {
			return st.Pools[i].UIN < st.Pools[j].UIN
		}
		if st.Pools[i].Version != st.Pools[j].Version {
			return st.Pools[i].Version < st.Pools[j].Version
		}
		if st.Pools[i].AndroidID != st.Pools[j].AndroidID {
			return st.Pools[i].AndroidID < st.Pools[j].AndroidID
		}
		if st.Pools[i].ClientIP != st.Pools[j].ClientIP {
			return st.Pools[i].ClientIP < st.Pools[j].ClientIP
		}
		return st.Pools[i].GUID < st.Pools[j].GUID
	})
	sessionIndex := 0
	for poolIndex := range st.Pools {
		for sessionIdx := range st.Pools[poolIndex].Sessions {
			st.Pools[poolIndex].Sessions[sessionIdx].Index = sessionIndex
			sessionIndex++
		}
	}
	return st
}

func poolUseCount(pool PoolStatus) int64 {
	var total int64
	for _, sess := range pool.Sessions {
		total += sess.UseCount
	}
	return total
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
