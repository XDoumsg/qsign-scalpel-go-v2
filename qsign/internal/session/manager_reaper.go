package session

import (
	"qsign/internal/config"
	"qsign/internal/env"
	"time"
)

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
	return firstErr
}

func (m *Manager) sessionKey(envData env.Data, protocol config.Protocol) key {
	k := key{Version: protocol.Version}
	if m != nil && m.cfg != nil && m.cfg.ShareToken {
		if envData.UIN == 0 {
			k.ClientIP = envData.ClientIP
			return k
		}
		k.UIN = envData.UIN
		return k
	}
	k.UIN = envData.UIN
	k.AndroidID = envData.AndroidID
	k.GUID = envData.GUID
	if envData.UIN == 0 {
		k.ClientIP = envData.ClientIP
	}
	return k
}
