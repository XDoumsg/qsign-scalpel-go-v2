package session

import "context"

// beginOperation prevents publication after shutdown and lets Close join creations.
func (m *Manager) beginOperation(ctx context.Context) (context.Context, func(), error) {
	m.mu.Lock()
	if m.closing {
		m.mu.Unlock()
		return nil, nil, ErrClosed
	}
	m.workers.Add(1)
	lifetime := m.lifecycleCtx
	m.mu.Unlock()
	child, cancel := context.WithCancel(ctx)
	stop := func() bool { return false }
	if lifetime != nil {
		stop = context.AfterFunc(lifetime, cancel)
	}
	return child, func() { stop(); cancel(); m.workers.Done() }, nil
}

func (m *Manager) backgroundContext() context.Context {
	if m.lifecycleCtx != nil {
		return m.lifecycleCtx
	}
	return context.Background()
}

func (m *Manager) acquireRotation(ctx context.Context) error {
	if m.rotationGate == nil {
		return ctx.Err()
	}
	select {
	case m.rotationGate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) releaseRotation() {
	if m.rotationGate != nil {
		<-m.rotationGate
	}
}

func (m *Manager) sharedPool() bool {
	return m.cfg != nil && m.cfg.ShareToken && !useHypervisorWorker(m.engine)
}
