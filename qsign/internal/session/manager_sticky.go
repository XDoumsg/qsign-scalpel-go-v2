package session

import (
	"context"
	"qsign/internal/config"
	"qsign/internal/env"
	"time"
)

// getSticky binds one worker to the full device key. A borrowed worker is kept
// private until its environment has been set, including from concurrent callers.
func (m *Manager) getSticky(ctx context.Context, envData env.Data, protocol config.Protocol, k key) (*Session, error) {
	for {
		m.mu.Lock()
		if m.closing {
			m.mu.Unlock()
			return nil, ErrClosed
		}
		if err := ctx.Err(); err != nil {
			m.mu.Unlock()
			return nil, err
		}
		m.pruneClosedLocked(k)
		if list := m.sessions[k]; len(list) > 0 {
			sess := m.pickLocked(k, list)
			m.mu.Unlock()
			return sess, nil
		}
		if call := m.creating[k]; call != nil {
			m.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-call.done:
			}
			if call.err != nil {
				return nil, call.err
			}
			continue
		}
		call := &createCall{done: make(chan struct{})}
		m.creating[k] = call
		m.mu.Unlock()

		if err := m.ensureSessionCapacity(1); err != nil {
			m.finishCreate(k, call, nil, err)
			return nil, err
		}
		m.mu.Lock()
		sess := m.popPrestartLocked(protocol.Version)
		m.mu.Unlock()
		var err error
		if sess != nil {
			err = sess.SetEnv(ctx, envData)
			m.requestPrestartFill(protocol.Version)
		} else {
			var created []*Session
			created, err = m.createSessions(ctx, envData, protocol, 1)
			if len(created) > 0 {
				sess = created[0]
			}
		}
		m.mu.Lock()
		m.releaseSessionCapacityLocked(1)
		if m.closing {
			err = ErrClosed
		} else if err == nil {
			err = ctx.Err()
		}
		if err == nil {
			now := time.Now()
			m.sessions[k] = []*sessionEntry{{session: sess, createdAt: now, lastUsed: now, useCount: 1}}
		}
		m.mu.Unlock()
		if err != nil && sess != nil {
			_ = sess.Close()
		}
		m.finishCreate(k, call, []*Session{sess}, err)
		if err != nil {
			return nil, err
		}
		return sess, nil
	}
}
