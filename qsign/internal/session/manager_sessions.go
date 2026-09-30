package session

import (
	"context"
	"encoding/hex"
	"fmt"
	"qsign/internal/channel"
	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/exchange"
	"qsign/internal/profile"
	"qsign/internal/sign"
	"sync"
	"time"
)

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
			entries = append(entries, &sessionEntry{session: sess, createdAt: lastUsed, lastUsed: lastUsed})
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
	if m.sharedPool() {
		index = m.next[k] % len(list)
		m.next[k] = (index + 1) % len(list)
	}
	list[index].lastUsed = time.Now()
	list[index].useCount++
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
	if m == nil || m.closing || useHypervisorWorker(m.engine) || m.maxAgeTTL <= 0 {
		return nil
	}
	list := m.sessions[k]
	if len(list) == 0 {
		return nil
	}
	if repl := m.replacing[k]; repl != nil {
		for _, entry := range list {
			if entry != nil && entry.session != nil && time.Since(entry.createdAt) >= m.maxAgeTTL {
				entry.lastUsed = time.Now()
				entry.useCount++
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
		if now.Sub(entry.createdAt) < m.maxAgeTTL {
			continue
		}
		entry.lastUsed = now
		entry.useCount++
		m.replacing[k] = &sessionReplacement{
			done:  make(chan struct{}),
			index: i,
			old:   entry.session,
		}
		m.workers.Add(1)
		go func(repl *sessionReplacement) {
			defer m.workers.Done()
			m.replaceExpiredSession(k, envData, protocol, repl)
		}(m.replacing[k])
		return entry.session
	}
	return nil
}

func (m *Manager) replaceExpiredSession(k key, envData env.Data, protocol config.Protocol, repl *sessionReplacement) {
	defer close(repl.done)
	ctx := m.backgroundContext()
	if err := m.acquireRotation(ctx); err != nil {
		return
	}
	defer m.releaseRotation()
	newSession, err := m.newSession(ctx, m.sessionOptions(envData, protocol))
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
	if m.closing || m.replacing[k] != repl {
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
	now := time.Now()
	entry.createdAt = now
	entry.lastUsed = now
	entry.useCount = 0
	list[repl.index] = entry
	if m.next[k] >= len(list) {
		m.next[k] = 0
	}
	m.workers.Add(1)
	go func(sess *Session) {
		defer m.workers.Done()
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
		if m.closing {
			m.mu.Unlock()
			return ErrClosed
		}
		if m.totalSessionCountLocked()+m.pendingSessions+needed <= m.maxSession {
			m.pendingSessions += needed
			m.mu.Unlock()
			return nil
		}
		// Bound HY workers carry device state; capacity pressure must not
		// silently evict that state or temporarily unbind a busy worker.
		if useHypervisorWorker(m.engine) {
			m.mu.Unlock()
			return fmt.Errorf("session limit reached")
		}
		candidate, ok := m.popOldestSessionCandidateLocked(skipped)
		m.mu.Unlock()
		if !ok {
			return fmt.Errorf("session limit reached")
		}
		closed, err := candidate.entry.session.CloseIfIdle()
		if err != nil {
			m.mu.Lock()
			m.restoreSessionCandidateLocked(candidate)
			m.mu.Unlock()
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

func (m *Manager) releaseSessionCapacity(needed int) {
	if m == nil || m.maxSession <= 0 || needed <= 0 {
		return
	}
	m.mu.Lock()
	m.releaseSessionCapacityLocked(needed)
	m.mu.Unlock()
}

func (m *Manager) releaseSessionCapacityLocked(needed int) {
	m.pendingSessions -= needed
	if m.pendingSessions < 0 {
		m.pendingSessions = 0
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
	if m.closing {
		_ = candidate.entry.session.Close()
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
