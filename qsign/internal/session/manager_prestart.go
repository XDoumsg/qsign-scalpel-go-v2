package session

import (
	"qsign/internal/config"
	"qsign/internal/env"
	"sort"
	"time"
)

const defaultPrestartTTL = 600 * time.Second

func (m *Manager) startPrestart() {
	if m == nil || m.cfg == nil || !m.cfg.Prestart.Enable {
		return
	}
	ttl := time.Duration(m.cfg.Prestart.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = defaultPrestartTTL
	}
	m.prestartTTL = ttl

	m.mu.Lock()
	for _, item := range m.cfg.Prestart.Versions {
		if item.Version == "" || item.Count <= 0 {
			continue
		}
		protocol, err := m.cfg.MustProtocol(item.Version)
		if err != nil {
			continue
		}
		m.prestart[protocol.Version] = &prestartPool{
			version: protocol.Version,
			target:  item.Count,
		}
	}
	if len(m.prestart) == 0 {
		m.mu.Unlock()
		return
	}
	m.stopPrestart = make(chan struct{})
	m.prestartDone = make(chan struct{})
	versions := make([]string, 0, len(m.prestart))
	for version := range m.prestart {
		versions = append(versions, version)
	}
	m.mu.Unlock()

	for _, version := range versions {
		m.requestPrestartFill(version)
	}
	go m.prestartLoop()
}

func (m *Manager) prestartLoop() {
	defer close(m.prestartDone)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			m.maintainPrestart(time.Now())
		case <-m.stopPrestart:
			return
		}
	}
}

func (m *Manager) maintainPrestart(now time.Time) {
	if m == nil {
		return
	}
	var versions []string
	type expiredPrestart struct {
		version string
		entry   *sessionEntry
	}
	var expired []expiredPrestart
	m.mu.Lock()
	if m.closing {
		m.mu.Unlock()
		return
	}
	for version, pool := range m.prestart {
		if pool == nil {
			continue
		}
		kept := pool.ready[:0]
		for _, entry := range pool.ready {
			if entry == nil || entry.session == nil || entry.session.IsClosed() {
				continue
			}
			if m.prestartTTL > 0 && now.Sub(entry.createdAt) >= m.prestartTTL {
				expired = append(expired, expiredPrestart{version: version, entry: entry})
				pool.expired++
				pool.creating++
				m.workers.Add(1)
				continue
			}
			kept = append(kept, entry)
		}
		pool.ready = kept
		versions = append(versions, version)
	}
	m.mu.Unlock()

	for _, version := range versions {
		m.requestPrestartFill(version)
	}
	for _, item := range expired {
		go func(version string, entry *sessionEntry) { defer m.workers.Done(); m.replacePrestart(version, entry) }(item.version, item.entry)
	}
}

func (m *Manager) requestPrestartFill(version string) {
	if m == nil || version == "" {
		return
	}
	m.mu.Lock()
	pool := m.prestart[version]
	if m.closing || pool == nil {
		m.mu.Unlock()
		return
	}
	missing := pool.target - len(pool.ready) - pool.creating
	if missing <= 0 {
		m.mu.Unlock()
		return
	}
	pool.creating += missing
	m.workers.Add(missing)
	m.mu.Unlock()

	for i := 0; i < missing; i++ {
		go func() { defer m.workers.Done(); m.createPrestart(version) }()
	}
}

func (m *Manager) createPrestart(version string) {
	ctx := m.backgroundContext()
	if err := m.acquireRotation(ctx); err != nil {
		m.finishPrestartCreate(version, nil, err)
		return
	}
	defer m.releaseRotation()
	protocol, err := m.protocol(version)
	if err != nil {
		m.finishPrestartCreate(version, nil, err)
		return
	}
	sess, err := m.newSession(ctx, m.sessionOptions(m.prestartEnv(protocol), protocol))
	if err != nil {
		m.finishPrestartCreate(version, nil, err)
		return
	}
	if err := m.warmSession(ctx, sess, protocol); err != nil {
		_ = sess.Close()
		m.finishPrestartCreate(version, nil, err)
		return
	}
	m.finishPrestartCreate(version, sess, nil)
}

func (m *Manager) replacePrestart(version string, old *sessionEntry) {
	ctx := m.backgroundContext()
	if err := m.acquireRotation(ctx); err != nil {
		m.finishPrestartReplace(version, old, nil, err)
		return
	}
	defer m.releaseRotation()
	protocol, err := m.protocol(version)
	if err != nil {
		m.finishPrestartReplace(version, old, nil, err)
		return
	}
	sess, err := m.newSession(ctx, m.sessionOptions(m.prestartEnv(protocol), protocol))
	if err != nil {
		m.finishPrestartReplace(version, old, nil, err)
		return
	}
	if err := m.warmSession(ctx, sess, protocol); err != nil {
		_ = sess.Close()
		m.finishPrestartReplace(version, old, nil, err)
		return
	}
	m.finishPrestartReplace(version, old, sess, nil)
}

func (m *Manager) finishPrestartCreate(version string, sess *Session, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	pool := m.prestart[version]
	if pool == nil {
		if sess != nil {
			_ = sess.Close()
		}
		return
	}
	if pool.creating > 0 {
		pool.creating--
	}
	if err != nil {
		pool.failed++
		pool.lastError = err.Error()
		return
	}
	if sess == nil {
		pool.failed++
		pool.lastError = "prestart session is nil"
		return
	}
	pool.ready = append(pool.ready, &sessionEntry{session: sess, createdAt: time.Now(), lastUsed: time.Now()})
	pool.lastError = ""
	pool.lastSuccessUnix = time.Now().Unix()
}

func (m *Manager) finishPrestartReplace(version string, old *sessionEntry, sess *Session, err error) {
	var closeOld *Session
	m.mu.Lock()
	pool := m.prestart[version]
	if pool == nil {
		m.mu.Unlock()
		if sess != nil {
			_ = sess.Close()
		}
		if old != nil && old.session != nil {
			_ = old.session.Close()
		}
		return
	}
	if pool.creating > 0 {
		pool.creating--
	}
	if err != nil {
		pool.failed++
		pool.lastError = err.Error()
		if old != nil && old.session != nil && !old.session.IsClosed() {
			pool.ready = append(pool.ready, old)
		}
		m.mu.Unlock()
		return
	}
	if sess == nil {
		pool.failed++
		pool.lastError = "prestart session is nil"
		if old != nil && old.session != nil && !old.session.IsClosed() {
			pool.ready = append(pool.ready, old)
		}
		m.mu.Unlock()
		return
	}
	now := time.Now()
	pool.ready = append(pool.ready, &sessionEntry{session: sess, createdAt: now, lastUsed: now})
	pool.lastError = ""
	pool.lastSuccessUnix = now.Unix()
	if old != nil {
		closeOld = old.session
	}
	m.mu.Unlock()
	if closeOld != nil {
		_ = closeOld.Close()
	}
}

func (m *Manager) popPrestartLocked(version string) *Session {
	pool := m.prestart[version]
	if pool == nil || len(pool.ready) == 0 {
		return nil
	}
	entry := pool.ready[0]
	copy(pool.ready, pool.ready[1:])
	pool.ready[len(pool.ready)-1] = nil
	pool.ready = pool.ready[:len(pool.ready)-1]
	if entry == nil {
		return nil
	}
	return entry.session
}

func (m *Manager) recordPrestartFailureLocked(version string, err error) {
	pool := m.prestart[version]
	if pool == nil || err == nil {
		return
	}
	pool.failed++
	pool.lastError = err.Error()
}

func (m *Manager) prestartEnv(protocol config.Protocol) env.Data {
	return env.Data{
		UIN:       0,
		AndroidID: "prestart-" + protocol.Version,
		GUID:      "prestart-" + protocol.Version,
		Protocol:  protocol,
	}
}

func (m *Manager) prestartStatusesLocked() []PrestartStatus {
	statuses := make([]PrestartStatus, 0, len(m.prestart))
	for _, pool := range m.prestart {
		if pool == nil {
			continue
		}
		statuses = append(statuses, PrestartStatus{
			Version:         pool.version,
			Target:          pool.target,
			Ready:           len(pool.ready),
			Creating:        pool.creating,
			Expired:         pool.expired,
			Failed:          pool.failed,
			LastError:       pool.lastError,
			LastSuccessUnix: pool.lastSuccessUnix,
		})
	}
	sort.Slice(statuses, func(i, j int) bool {
		return statuses[i].Version < statuses[j].Version
	})
	return statuses
}

func (m *Manager) prestartSessionCountLocked() int {
	total := 0
	for _, pool := range m.prestart {
		if pool != nil {
			total += len(pool.ready) + pool.creating
		}
	}
	return total
}

func (m *Manager) closePrestartLocked() []*Session {
	sessions := make([]*Session, 0)
	for _, pool := range m.prestart {
		if pool == nil {
			continue
		}
		for _, entry := range pool.ready {
			if entry != nil && entry.session != nil {
				sessions = append(sessions, entry.session)
			}
		}
		pool.ready = nil
		pool.creating = 0
	}
	m.prestart = make(map[string]*prestartPool)
	return sessions
}

func (m *Manager) stopPrestartLocked() (chan struct{}, chan struct{}, bool) {
	if m == nil || m.stopPrestart == nil || m.prestartDone == nil || m.prestartStopped {
		return nil, nil, false
	}
	m.prestartStopped = true
	return m.stopPrestart, m.prestartDone, true
}
