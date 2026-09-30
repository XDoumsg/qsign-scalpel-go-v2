package session

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qsign/internal/env"
)

func newHYTestManager(t *testing.T) *Manager {
	t.Helper()
	cfg := testPrestartConfig()
	cfg.Protocols[0].Count = 4
	m, err := NewManager(ManagerOptions{Config: cfg, Engine: "hypervisor"})
	if err != nil {
		t.Fatal(err)
	}
	m.newSession = func(_ context.Context, opts Options) (*Session, error) { return newSignedSkeleton(opts.Env), nil }
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func TestManagerHypervisorStickyDeviceKeys(t *testing.T) {
	m := newHYTestManager(t)
	base := env.Data{UIN: 123, AndroidID: "android", GUID: "guid", ClientIP: "127.0.0.1"}
	var calls atomic.Int32
	m.newSession = func(_ context.Context, opts Options) (*Session, error) {
		calls.Add(1)
		return NewSkeleton(opts.Env), nil
	}
	const n = 32
	results := make(chan *Session, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := m.Get(context.Background(), base, "9.1.16")
			if err != nil {
				t.Error(err)
				return
			}
			results <- s
		}()
	}
	wg.Wait()
	close(results)
	var first *Session
	for s := range results {
		if first == nil {
			first = s
		}
		if s != first {
			t.Fatal("same device routed to different workers")
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("created %d workers for one device", calls.Load())
	}
	variants := []env.Data{base, base, base, base}
	variants[0].AndroidID = "other"
	variants[1].GUID = "other"
	variants[2].ClientIP = "127.0.0.2"
	variants[3].UIN++
	for _, e := range variants {
		s, err := m.Get(context.Background(), e, "9.1.16")
		if err != nil {
			t.Fatal(err)
		}
		if s == first {
			t.Fatal("different device reused worker")
		}
	}
	m.mu.Lock()
	m.maxAgeTTL = time.Nanosecond
	m.mu.Unlock()
	again, err := m.Get(context.Background(), base, "9.1.16")
	if err != nil || again != first {
		t.Fatalf("age rotation broke sticky route: %v", err)
	}
	if calls.Load() != 5 {
		t.Fatalf("unexpected pool size %d", calls.Load())
	}
	status := m.Status()
	if status.ShareToken || status.Total != 5 {
		t.Fatalf("unexpected status: %+v", status)
	}
	for _, p := range status.Pools {
		if p.Count != 1 {
			t.Fatalf("non-sticky pool %+v", p)
		}
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	replacement, err := m.Get(context.Background(), base, "9.1.16")
	if err != nil || replacement == first {
		t.Fatalf("dead worker was not replaced: %v", err)
	}
}

func TestManagerHypervisorBorrowsWorkerOnce(t *testing.T) {
	m := newHYTestManager(t)
	if count, err := m.AddWorker(context.Background(), "9.1.16", 2); err != nil || count != 2 {
		t.Fatalf("AddWorker=%d, %v", count, err)
	}
	m.mu.Lock()
	standby := m.prestart["9.1.16"].ready[0].session
	m.mu.Unlock()
	e := env.Data{UIN: 123, AndroidID: "a", GUID: "g"}
	first, err := m.Get(context.Background(), e, "9.1.16")
	if err != nil || first != standby {
		t.Fatalf("standby not borrowed: %v", err)
	}
	if first.Env.AndroidID != e.AndroidID {
		t.Fatal("standby environment not bound")
	}
	again, err := m.Get(context.Background(), e, "9.1.16")
	if err != nil || again != first {
		t.Fatalf("standby binding lost: %v", err)
	}
	e.GUID = "other"
	other, err := m.Get(context.Background(), e, "9.1.16")
	if err != nil || other == first {
		t.Fatalf("borrowed worker shared: %v", err)
	}
	if count, err := m.WorkerCount("9.1.16"); err != nil || count != 2 {
		t.Fatalf("WorkerCount=%d, %v", count, err)
	}
}

func TestManagerHypervisorCloseRacingCreate(t *testing.T) {
	for _, operation := range []string{"get", "add", "prestart", "prestart-replace"} {
		t.Run(operation, func(t *testing.T) {
			m := newHYTestManager(t)
			started := make(chan struct{})
			canceled := make(chan struct{})
			release := make(chan struct{})
			created := make(chan *Session, 1)
			m.newSession = func(ctx context.Context, opts Options) (*Session, error) {
				close(started)
				<-ctx.Done()
				close(canceled)
				<-release // Deliberately return a late success after cancellation.
				s := newSignedSkeleton(opts.Env)
				created <- s
				return s, nil
			}
			result := make(chan error, 1)
			switch operation {
			case "get":
				go func() {
					_, err := m.Get(context.Background(), env.Data{UIN: 1, AndroidID: "a", GUID: "g"}, "9.1.16")
					result <- err
				}()
			case "add":
				go func() { _, err := m.AddWorker(context.Background(), "9.1.16", 1); result <- err }()
			default:
				m.mu.Lock()
				pool := &prestartPool{version: "9.1.16", target: 1}
				if operation == "prestart-replace" {
					pool.ready = entriesForSessions([]*Session{newSignedSkeleton(m.prestartEnv(m.cfg.Protocols[0]))}, time.Now().Add(-time.Hour))
					m.prestartTTL = time.Second
				}
				m.prestart["9.1.16"] = pool
				m.mu.Unlock()
				if operation == "prestart-replace" {
					m.maintainPrestart(time.Now())
				} else {
					m.requestPrestartFill("9.1.16")
				}
			}
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("factory not started")
			}
			closed := make(chan error, 1)
			go func() { closed <- m.Close() }()
			select {
			case <-canceled:
			case <-time.After(2 * time.Second):
				t.Fatal("creation not canceled")
			}
			select {
			case <-closed:
				t.Fatal("Close returned before late worker cleanup")
			default:
			}
			close(release)
			select {
			case err := <-closed:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Close did not finish")
			}
			s := <-created
			if !s.IsClosed() {
				t.Fatal("late session leaked")
			}
			if operation == "get" || operation == "add" {
				if err := <-result; err == nil {
					t.Fatal("late session was published")
				}
			}
			if got := m.Status(); got.Total != 0 || len(got.Prestart) != 0 || got.CreatingPools != 0 {
				t.Fatalf("sessions published after close: %+v", got)
			}
			_, err := m.Get(context.Background(), env.Data{}, "9.1.16")
			if !errors.Is(err, ErrClosed) {
				t.Fatalf("Get after Close: %v", err)
			}
		})
	}
}
