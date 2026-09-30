package session

import (
	"qsign/internal/config"
	"qsign/internal/env"
	"time"
)

func (m *Manager) startReaper() {
	if m == nil || (m.idleTTL <= 0 && m.maxSession <= 0) {
		return
	}
	m.stopReaper = make(chan struct{})
	m.reaperDone = make(chan struct{})
	go m.reapIdleLoop(time.Second)
}

func (m *Manager) reapIdleLoop(interval time.Duration) {
	defer close(m.reaperDone)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			m.reapIdle(time.Now())
			m.reapExcess()
		case <-m.stopReaper:
			return
		}
	}
}

func (m *Manager) reapIdle(now time.Time) int {
	if m == nil || (!useHypervisorWorker(m.engine) && m.idleTTL <= 0) {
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
			// HY workers own idle expiration. The parent only removes dead
			// routes; a long-running request is not an idle session.
			remove := now.Sub(entry.lastUsed) >= m.idleTTL
			if useHypervisorWorker(m.engine) {
				remove = entry.session.IsClosed()
			}
			if remove {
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

func (m *Manager) reapExcess() int {
	if m == nil || m.maxSession <= 0 {
		return 0
	}
	removed := 0
	skipped := make(map[*Session]bool)
	for {
		m.mu.Lock()
		if m.totalSessionCountLocked() <= m.maxSession {
			m.mu.Unlock()
			return removed
		}
		candidate, ok := m.popOldestSessionCandidateLocked(skipped)
		m.mu.Unlock()
		if !ok {
			return removed
		}
		closed, err := candidate.entry.session.CloseIfIdle()
		if err != nil {
			m.mu.Lock()
			m.restoreSessionCandidateLocked(candidate)
			m.mu.Unlock()
			return removed
		}
		m.mu.Lock()
		if closed {
			m.cleanupEmptyKeyLocked(candidate.key)
			removed++
		} else {
			skipped[candidate.entry.session] = true
			m.restoreSessionCandidateLocked(candidate)
		}
		m.mu.Unlock()
	}
}

func (m *Manager) deleteEnvForKeyLocked(k key) {
	if m == nil || k.UIN == 0 {
		return
	}
	if useHypervisorWorker(m.engine) {
		for other, entries := range m.sessions {
			if other.UIN == k.UIN && len(entries) > 0 {
				return
			}
		}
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
	if m.closing {
		done := m.closeDone
		m.mu.Unlock()
		if done != nil {
			<-done
		}
		return m.closeErr
	}
	m.closing = true
	if m.closeDone == nil {
		m.closeDone = make(chan struct{})
	}
	if m.cancelLifecycle != nil {
		m.cancelLifecycle()
	}
	sessions := m.sessions
	m.sessions = make(map[key][]*sessionEntry)
	m.next = make(map[key]int)
	m.envByUIN = make(map[int64]env.Data)
	m.replacing = make(map[key]*sessionReplacement)
	prestartSessions := m.closePrestartLocked()
	stop, done, shouldWait := m.stopReaperLocked()
	prestartStop, prestartDone, shouldWaitPrestart := m.stopPrestartLocked()
	m.mu.Unlock()
	if shouldWait {
		close(stop)
		<-done
	}
	if shouldWaitPrestart {
		close(prestartStop)
		<-prestartDone
	}

	var firstErr error
	for _, sess := range prestartSessions {
		if err := sess.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, list := range sessions {
		for _, sess := range sessionsFromEntries(list) {
			if err := sess.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	m.workers.Wait()
	m.mu.Lock()
	m.closeErr = firstErr
	close(m.closeDone)
	m.mu.Unlock()
	return firstErr
}

func (m *Manager) sessionKey(envData env.Data, protocol config.Protocol) key {
	k := key{
		UIN:      envData.UIN,
		ClientIP: envData.ClientIP,
		Version:  protocol.Version,
	}
	if useHypervisorWorker(m.engine) {
		k.AndroidID = envData.AndroidID
		k.GUID = envData.GUID
	}
	return k
}
