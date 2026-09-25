package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/exchange"
	"qsign/internal/sign"
	"sync/atomic"
	"testing"
	"time"
)

func TestManagerEvictsOldestIdleSessionAtMaxSessionCount(t *testing.T) {
	cfg := &config.Config{
		InitVersion:     "9.1.16",
		AutoRegister:    true,
		ShareToken:      true,
		MaxSessionCount: 1,
		Protocols: []config.Protocol{{
			Version: "9.1.16",
			Path:    "library/9.1.16",
			Qua:     "V1_AND_SQ_9.1.16_8032_YYB_D",
			Count:   1,
		}},
	}
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		return newSignedSkeleton(opts.Env), nil
	}
	if _, err := manager.Fetch(context.Background(), env.Data{UIN: 10086, AndroidID: "android-a", GUID: "guid-a"}, "9.1.16"); err != nil {
		t.Fatal(err)
	}
	workerCount, err := manager.AddWorker(context.Background(), "9.1.16", 1)
	if err != nil {
		t.Fatal(err)
	}
	if workerCount != 1 {
		t.Fatalf("worker count = %d, want 1", workerCount)
	}
	if manager.Contains(10086) {
		t.Fatal("expected oldest user session registration to be removed")
	}
	manager.mu.Lock()
	if got := manager.totalSessionCountLocked(); got != 1 {
		manager.mu.Unlock()
		t.Fatalf("total sessions = %d, want 1", got)
	}
	manager.mu.Unlock()
}

func TestManagerReturnsLimitWhenAllSessionsBusy(t *testing.T) {
	cfg := &config.Config{
		InitVersion:     "9.1.16",
		AutoRegister:    true,
		ShareToken:      true,
		MaxSessionCount: 1,
		Protocols: []config.Protocol{{
			Version: "9.1.16",
			Path:    "library/9.1.16",
			Qua:     "V1_AND_SQ_9.1.16_8032_YYB_D",
			Count:   1,
		}},
	}
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		return newSignedSkeleton(opts.Env), nil
	}
	first, err := manager.Fetch(context.Background(), env.Data{UIN: 10086, AndroidID: "android-a", GUID: "guid-a"}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	if err := first.acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer first.release()
	if _, err := manager.AddWorker(context.Background(), "9.1.16", 1); err == nil {
		t.Fatal("expected max session count error when every session is busy")
	}
	if !manager.Contains(10086) {
		t.Fatal("expected busy user session to remain registered")
	}
	manager.mu.Lock()
	if got := manager.totalSessionCountLocked(); got != 1 {
		manager.mu.Unlock()
		t.Fatalf("total sessions = %d, want 1", got)
	}
	manager.mu.Unlock()
}

func TestManagerReservesCapacityDuringConcurrentCreation(t *testing.T) {
	cfg := &config.Config{
		InitVersion:     "9.1.16",
		AutoRegister:    true,
		ShareToken:      true,
		MaxSessionCount: 1,
		Protocols: []config.Protocol{{
			Version: "9.1.16",
			Path:    "library/9.1.16",
			Qua:     "V1_AND_SQ_9.1.16_8032_YYB_D",
			Count:   1,
		}},
	}
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	creationStarted := make(chan struct{})
	finishCreation := make(chan struct{})
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		close(creationStarted)
		<-finishCreation
		return newSignedSkeleton(opts.Env), nil
	}

	firstDone := make(chan error, 1)
	go func() {
		_, fetchErr := manager.Fetch(context.Background(), env.Data{UIN: 10086, AndroidID: "android-a", GUID: "guid-a"}, "9.1.16")
		firstDone <- fetchErr
	}()
	<-creationStarted

	if _, err := manager.Fetch(context.Background(), env.Data{UIN: 10087, AndroidID: "android-b", GUID: "guid-b"}, "9.1.16"); err == nil {
		t.Fatal("expected pending session creation to count toward the limit")
	}
	close(finishCreation)
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}

	manager.mu.Lock()
	defer manager.mu.Unlock()
	if got := manager.totalSessionCountLocked(); got != 1 {
		t.Fatalf("total sessions = %d, want 1", got)
	}
	if manager.pendingSessions != 0 {
		t.Fatalf("pending sessions = %d, want 0", manager.pendingSessions)
	}
}

func TestManagerReapsSessionsAboveConfiguredLimit(t *testing.T) {
	cfg := &config.Config{
		InitVersion:     "9.1.16",
		MaxSessionCount: 1,
		Protocols:       []config.Protocol{{Version: "9.1.16"}},
	}
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	oldest := newSignedSkeleton(env.Data{UIN: 10086})
	middle := newSignedSkeleton(env.Data{UIN: 10087})
	newest := newSignedSkeleton(env.Data{UIN: 10088})
	manager.mu.Lock()
	manager.sessions[key{UIN: 10086, Version: "9.1.16"}] = []*sessionEntry{{session: oldest, lastUsed: now.Add(-3 * time.Minute)}}
	manager.sessions[key{UIN: 10087, Version: "9.1.16"}] = []*sessionEntry{{session: middle, lastUsed: now.Add(-2 * time.Minute)}}
	manager.sessions[key{UIN: 10088, Version: "9.1.16"}] = []*sessionEntry{{session: newest, lastUsed: now.Add(-time.Minute)}}
	manager.mu.Unlock()

	if removed := manager.reapExcess(); removed != 2 {
		t.Fatalf("removed sessions = %d, want 2", removed)
	}
	if !oldest.IsClosed() || !middle.IsClosed() || newest.IsClosed() {
		t.Fatal("expected the two oldest idle sessions to be closed")
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if got := manager.totalSessionCountLocked(); got != 1 {
		t.Fatalf("total sessions = %d, want 1", got)
	}
}

func TestManagerReplacesExpiredSessionWhenIdle(t *testing.T) {
	cfg := &config.Config{
		InitVersion:          "9.1.16",
		AutoRegister:         true,
		ShareToken:           true,
		SessionMaxAgeSeconds: 1,
		Protocols: []config.Protocol{{
			Version: "9.1.16",
			Path:    "library/9.1.16",
			Qua:     "V1_AND_SQ_9.1.16_8032_YYB_D",
			Count:   1,
		}},
	}
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	var created int
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		created++
		return newSignedSkeleton(opts.Env), nil
	}
	first, err := manager.Fetch(context.Background(), env.Data{UIN: 10086, AndroidID: "android-a", GUID: "guid-a"}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	manager.mu.Lock()
	if list := manager.sessions[key{UIN: 10086, Version: "9.1.16"}]; len(list) > 0 {
		list[0].createdAt = time.Now().Add(-2 * time.Second)
	}
	manager.mu.Unlock()
	second, err := manager.Fetch(context.Background(), env.Data{UIN: 10086, AndroidID: "android-a", GUID: "guid-a"}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	if second != first {
		t.Fatal("expected expired session to stay available during background rotation")
	}
	time.Sleep(100 * time.Millisecond)
	third, err := manager.Fetch(context.Background(), env.Data{UIN: 10086, AndroidID: "android-a", GUID: "guid-a"}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	if third == first {
		t.Fatal("expected background rotation to replace the session")
	}
	if created != 2 {
		t.Fatalf("created = %d, want 2", created)
	}
}

func TestManagerRotatesExpiredSessionInBackground(t *testing.T) {
	cfg := &config.Config{
		InitVersion:          "9.1.16",
		AutoRegister:         true,
		ShareToken:           true,
		SessionMaxAgeSeconds: 1,
		Protocols: []config.Protocol{{
			Version: "9.1.16",
			Path:    "library/9.1.16",
			Qua:     "V1_AND_SQ_9.1.16_8032_YYB_D",
			Count:   1,
		}},
	}
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	var created atomic.Int32
	releaseReplacement := make(chan struct{})
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		if created.Add(1) == 1 {
			return newSignedSkeleton(opts.Env), nil
		}
		select {
		case <-releaseReplacement:
		case <-time.After(2 * time.Second):
			return nil, fmt.Errorf("replacement session creation timed out")
		}
		return newSignedSkeleton(opts.Env), nil
	}

	first, err := manager.Fetch(context.Background(), env.Data{UIN: 10086, AndroidID: "android-a", GUID: "guid-a"}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	manager.mu.Lock()
	if list := manager.sessions[key{UIN: 10086, Version: "9.1.16"}]; len(list) > 0 {
		list[0].createdAt = time.Now().Add(-2 * time.Second)
	}
	manager.mu.Unlock()

	done := make(chan struct{})
	var second *Session
	var secondErr error
	start := time.Now()
	go func() {
		second, secondErr = manager.Fetch(context.Background(), env.Data{UIN: 10086, AndroidID: "android-a", GUID: "guid-a"}, "9.1.16")
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("expired fetch should return old session before replacement finishes")
	}
	if secondErr != nil {
		t.Fatal(secondErr)
	}
	if second != first {
		t.Fatal("expected expired fetch to return existing session while replacement runs")
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatal("expired fetch took too long")
	}

	close(releaseReplacement)
	time.Sleep(100 * time.Millisecond)

	third, err := manager.Fetch(context.Background(), env.Data{UIN: 10086, AndroidID: "android-a", GUID: "guid-a"}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	if third == first {
		t.Fatal("expected background replacement to swap in a new session")
	}
	if created.Load() != 2 {
		t.Fatalf("created = %d, want 2", created.Load())
	}
}

func TestManagerRotationConcurrencyLimitSerializesBackgroundReplacements(t *testing.T) {
	cfg := &config.Config{
		InitVersion:                     "9.1.16",
		AutoRegister:                    true,
		ShareToken:                      true,
		SessionMaxAgeSeconds:            1,
		SessionRotationConcurrencyLimit: 1,
		Protocols: []config.Protocol{{
			Version: "9.1.16",
			Path:    "library/9.1.16",
			Qua:     "V1_AND_SQ_9.1.16_8032_YYB_D",
			Count:   1,
		}, {
			Version: "9.1.35",
			Path:    "library/9.1.35",
			Qua:     "V1_AND_SQ_9.1.35_8032_YYB_D",
			Count:   1,
		}},
	}
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}

	var created atomic.Int32
	var rotating atomic.Int32
	releaseFirst := make(chan struct{})
	releaseSecond := make(chan struct{})
	firstStarted := make(chan struct{})
	secondStarted := make(chan struct{})
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		if created.Add(1) <= 2 {
			return newSignedSkeleton(opts.Env), nil
		}
		switch rotating.Add(1) {
		case 1:
			close(firstStarted)
			<-releaseFirst
			return newSignedSkeleton(opts.Env), nil
		default:
			close(secondStarted)
			<-releaseSecond
			return newSignedSkeleton(opts.Env), nil
		}
	}

	if _, err := manager.Fetch(context.Background(), env.Data{UIN: 10086, AndroidID: "android-a", GUID: "guid-a"}, "9.1.16"); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Fetch(context.Background(), env.Data{UIN: 10087, AndroidID: "android-b", GUID: "guid-b"}, "9.1.35"); err != nil {
		t.Fatal(err)
	}
	manager.mu.Lock()
	if list := manager.sessions[key{UIN: 10086, Version: "9.1.16"}]; len(list) > 0 {
		list[0].createdAt = time.Now().Add(-2 * time.Second)
	}
	if list := manager.sessions[key{UIN: 10087, Version: "9.1.35"}]; len(list) > 0 {
		list[0].createdAt = time.Now().Add(-2 * time.Second)
	}
	manager.mu.Unlock()

	firstDone := make(chan struct{})
	secondDone := make(chan struct{})
	go func() {
		_, _ = manager.Fetch(context.Background(), env.Data{UIN: 10086, AndroidID: "android-a", GUID: "guid-a"}, "9.1.16")
		close(firstDone)
	}()
	select {
	case <-firstStarted:
	case <-time.After(time.Second):
		t.Fatal("first replacement did not start")
	}
	go func() {
		_, _ = manager.Fetch(context.Background(), env.Data{UIN: 10087, AndroidID: "android-b", GUID: "guid-b"}, "9.1.35")
		close(secondDone)
	}()
	select {
	case <-secondStarted:
		t.Fatal("second replacement should wait for the rotation slot")
	case <-time.After(100 * time.Millisecond):
	}
	close(releaseFirst)
	select {
	case <-secondStarted:
	case <-time.After(time.Second):
		t.Fatal("second replacement did not start after slot freed")
	}
	close(releaseSecond)
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("first fetch did not finish")
	}
	select {
	case <-secondDone:
	case <-time.After(time.Second):
		t.Fatal("second fetch did not finish")
	}
	if rotating.Load() != 2 {
		t.Fatalf("rotating = %d, want 2", rotating.Load())
	}
}

func TestManagerConsumesPrestartSessionAndRefills(t *testing.T) {
	cfg := testPrestartConfig()
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	var created atomic.Int32
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		created.Add(1)
		return newSignedSkeleton(opts.Env), nil
	}
	protocol := cfg.Protocols[0]
	standby := newSignedSkeleton(manager.prestartEnv(protocol))
	manager.mu.Lock()
	manager.prestart[protocol.Version] = &prestartPool{
		version: protocol.Version,
		target:  1,
		ready: []*sessionEntry{{
			session:   standby,
			createdAt: time.Now(),
			lastUsed:  time.Now(),
		}},
	}
	manager.mu.Unlock()

	got, err := manager.Fetch(context.Background(), env.Data{UIN: 10086, AndroidID: "android-a", GUID: "guid-a"}, protocol.Version)
	if err != nil {
		t.Fatal(err)
	}
	if got != standby {
		t.Fatal("expected fetch to consume the standby session")
	}
	if got.Env.UIN != 10086 || got.Env.AndroidID != "android-a" || got.Env.GUID != "guid-a" {
		t.Fatalf("standby env was not rebound: %+v", got.Env)
	}
	waitForTest(t, time.Second, func() bool {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		return created.Load() == 1 && len(manager.prestart[protocol.Version].ready) == 1
	})
	status := manager.Status()
	if status.Total != 1 {
		t.Fatalf("total = %d, want active sessions only", status.Total)
	}
	if len(status.Prestart) != 1 || status.Prestart[0].Ready != 1 || status.Prestart[0].Target != 1 {
		t.Fatalf("prestart status = %+v", status.Prestart)
	}
}

func TestManagerDoesNotUsePrestartForUnconfiguredVersion(t *testing.T) {
	cfg := testPrestartConfig()
	cfg.Protocols = append(cfg.Protocols, config.Protocol{
		Version: "9.1.35",
		Path:    "library/9.1.35",
		Qua:     "V1_AND_SQ_9.1.35_8032_YYB_D",
		Count:   1,
	})
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	protocol := cfg.Protocols[0]
	standby := newSignedSkeleton(manager.prestartEnv(protocol))
	var created atomic.Int32
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		created.Add(1)
		return newSignedSkeleton(opts.Env), nil
	}
	manager.mu.Lock()
	manager.prestart[protocol.Version] = &prestartPool{
		version: protocol.Version,
		target:  1,
		ready: []*sessionEntry{{
			session:   standby,
			createdAt: time.Now(),
			lastUsed:  time.Now(),
		}},
	}
	manager.mu.Unlock()

	got, err := manager.Fetch(context.Background(), env.Data{UIN: 10087, AndroidID: "android-b", GUID: "guid-b"}, "9.1.35")
	if err != nil {
		t.Fatal(err)
	}
	if got == standby {
		t.Fatal("unexpectedly consumed standby from a different version")
	}
	if created.Load() != 1 {
		t.Fatalf("created = %d, want normal session creation", created.Load())
	}
	manager.mu.Lock()
	ready := len(manager.prestart[protocol.Version].ready)
	manager.mu.Unlock()
	if ready != 1 {
		t.Fatalf("prestart ready = %d, want 1", ready)
	}
}

func TestManagerPrestartTTLReplacesBeforeClosingOld(t *testing.T) {
	cfg := testPrestartConfig()
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	protocol := cfg.Protocols[0]
	old := newSignedSkeleton(manager.prestartEnv(protocol))
	release := make(chan struct{})
	started := make(chan struct{})
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		close(started)
		<-release
		return newSignedSkeleton(opts.Env), nil
	}
	manager.prestartTTL = time.Second
	manager.mu.Lock()
	manager.prestart[protocol.Version] = &prestartPool{
		version: protocol.Version,
		target:  1,
		ready: []*sessionEntry{{
			session:   old,
			createdAt: time.Now().Add(-2 * time.Second),
			lastUsed:  time.Now().Add(-2 * time.Second),
		}},
	}
	manager.mu.Unlock()

	manager.maintainPrestart(time.Now())
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("replacement did not start")
	}
	if old.IsClosed() {
		t.Fatal("old standby closed before replacement was created")
	}
	close(release)
	waitForTest(t, time.Second, func() bool {
		return old.IsClosed()
	})
	status := manager.Status()
	if len(status.Prestart) != 1 || status.Prestart[0].Ready != 1 || status.Prestart[0].Expired != 1 {
		t.Fatalf("prestart status = %+v", status.Prestart)
	}
}

func TestManagerPrestartFailureRecorded(t *testing.T) {
	cfg := testPrestartConfig()
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	manager.newSession = func(context.Context, Options) (*Session, error) {
		return nil, fmt.Errorf("boom")
	}
	manager.mu.Lock()
	manager.prestart[cfg.Protocols[0].Version] = &prestartPool{version: cfg.Protocols[0].Version, target: 1}
	manager.mu.Unlock()

	manager.requestPrestartFill(cfg.Protocols[0].Version)
	waitForTest(t, time.Second, func() bool {
		status := manager.Status()
		return len(status.Prestart) == 1 && status.Prestart[0].Failed == 1
	})
	status := manager.Status()
	if status.Prestart[0].LastError != "boom" {
		t.Fatalf("last error = %q", status.Prestart[0].LastError)
	}
}

func TestManagerPrestartWarmFailureRecorded(t *testing.T) {
	cfg := testPrestartConfig()
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		sess := NewSkeleton(opts.Env)
		sess.signer = func(context.Context, sign.Request) (*sign.Result, error) {
			return nil, fmt.Errorf("warm failed")
		}
		return sess, nil
	}
	manager.mu.Lock()
	manager.prestart[cfg.Protocols[0].Version] = &prestartPool{version: cfg.Protocols[0].Version, target: 1}
	manager.mu.Unlock()

	manager.requestPrestartFill(cfg.Protocols[0].Version)
	waitForTest(t, time.Second, func() bool {
		status := manager.Status()
		return len(status.Prestart) == 1 && status.Prestart[0].Failed == 1
	})
	status := manager.Status()
	if status.Prestart[0].Ready != 0 || status.Prestart[0].LastError != "warm failed" {
		t.Fatalf("prestart status = %+v", status.Prestart[0])
	}
}

func TestManagerPrestartRefillIgnoresMaxSessionCount(t *testing.T) {
	cfg := testPrestartConfig()
	cfg.MaxSessionCount = 1
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	var created atomic.Int32
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		created.Add(1)
		return newSignedSkeleton(opts.Env), nil
	}
	protocol := cfg.Protocols[0]
	standby := newSignedSkeleton(manager.prestartEnv(protocol))
	manager.mu.Lock()
	manager.prestart[protocol.Version] = &prestartPool{
		version: protocol.Version,
		target:  1,
		ready: []*sessionEntry{{
			session:   standby,
			createdAt: time.Now(),
			lastUsed:  time.Now(),
		}},
	}
	manager.mu.Unlock()

	if _, err := manager.Fetch(context.Background(), env.Data{UIN: 10086, AndroidID: "android-a", GUID: "guid-a"}, protocol.Version); err != nil {
		t.Fatal(err)
	}
	waitForTest(t, time.Second, func() bool {
		status := manager.Status()
		return len(status.Prestart) == 1 && status.Prestart[0].Ready == 1
	})
	if created.Load() != 1 {
		t.Fatalf("created = %d, want refill even when ordinary session count is full", created.Load())
	}
	status := manager.Status()
	if status.Total != 1 || status.Prestart[0].Ready != 1 || status.Prestart[0].Failed != 0 || status.Prestart[0].LastError != "" {
		t.Fatalf("status = %+v", status)
	}
}

func TestManagerCloseClosesPrestartSessions(t *testing.T) {
	cfg := testPrestartConfig()
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	protocol := cfg.Protocols[0]
	standby := newSignedSkeleton(manager.prestartEnv(protocol))
	manager.mu.Lock()
	manager.prestart[protocol.Version] = &prestartPool{
		version: protocol.Version,
		target:  1,
		ready: []*sessionEntry{{
			session:   standby,
			createdAt: time.Now(),
			lastUsed:  time.Now(),
		}},
	}
	manager.mu.Unlock()

	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	if !standby.IsClosed() {
		t.Fatal("expected standby session to close")
	}
}

func testPrestartConfig() *config.Config {
	return &config.Config{
		InitVersion:  "9.1.16",
		AutoRegister: true,
		ShareToken:   true,
		Protocols: []config.Protocol{{
			Version: "9.1.16",
			Path:    "library/9.1.16",
			Qua:     "V1_AND_SQ_9.1.16_8032_YYB_D",
			Count:   1,
		}},
	}
}

func waitForTest(t *testing.T, timeout time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ok() {
		return
	}
	t.Fatal("condition was not met before timeout")
}

func newTestManager(t *testing.T, autoRegister bool, shareToken bool) *Manager {
	t.Helper()
	cfg := &config.Config{
		InitVersion:  "9.1.16",
		AutoRegister: autoRegister,
		ShareToken:   shareToken,
		Protocols: []config.Protocol{
			{
				Version:     "9.1.16",
				Path:        "library/9.1.16",
				Qua:         "V1_AND_SQ_9.1.16_8032_YYB_D",
				PackageName: "com.tencent.mobileqq",
			},
		},
	}
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		return newSignedSkeleton(opts.Env), nil
	}
	return manager
}

func newSignedSkeleton(envData env.Data) *Session {
	sess := NewSkeleton(envData)
	sess.signer = func(context.Context, sign.Request) (*sign.Result, error) {
		return &sign.Result{Sign: []byte{0x01}}, nil
	}
	return sess
}

func readTestFrame(conn net.Conn) ([]byte, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint32(head))
	payload := make([]byte, length-4)
	_, err := io.ReadFull(conn, payload)
	return payload, err
}

func parseTestOutgoingServiceFrame(payload []byte) ([]byte, error) {
	r := bytes.NewReader(payload)
	if _, err := readTestInt32(r); err != nil {
		return nil, err
	}
	if _, err := r.ReadByte(); err != nil {
		return nil, err
	}
	if err := discardTestBytes(r, exchange.PrefixUint32.Or(exchange.PrefixIncludeLength)); err != nil {
		return nil, err
	}
	if _, err := r.ReadByte(); err != nil {
		return nil, err
	}
	if err := discardTestBytes(r, exchange.PrefixUint32.Or(exchange.PrefixIncludeLength)); err != nil {
		return nil, err
	}
	encrypted := make([]byte, r.Len())
	if _, err := io.ReadFull(r, encrypted); err != nil {
		return nil, err
	}
	return exchange.ParseEncryptedServicePayload(buildTestIncomingServicePayload(encrypted))
}

func buildTestIncomingServicePayload(encrypted []byte) []byte {
	var b bytes.Buffer
	writeTestInt32(&b, 10)
	b.WriteByte(2)
	b.WriteByte(0)
	writeTestBytesNoFatal(&b, []byte("0"), exchange.PrefixUint32.Or(exchange.PrefixIncludeLength))
	b.Write(encrypted)
	return b.Bytes()
}

func buildTestSSOResponseService(t *testing.T, seq int32, retCode int32, command string, payload []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	writeTestInt32(&b, 4)
	writeTestInt32(&b, seq)
	writeTestInt32(&b, retCode)
	writeTestString(t, &b, "extra", exchange.PrefixUint32.Or(exchange.PrefixIncludeLength))
	writeTestString(t, &b, command, exchange.PrefixUint32.Or(exchange.PrefixIncludeLength))
	writeTestInt32(&b, 4)
	writeTestInt32(&b, 0)
	writeTestBytes(t, &b, []byte{0x09}, exchange.PrefixUint32.Or(exchange.PrefixIncludeLength))
	writeTestBytes(t, &b, payload, exchange.PrefixUint32.Or(exchange.PrefixIncludeLength))
	return b.Bytes()
}

func writeTestString(t *testing.T, b *bytes.Buffer, value string, prefix exchange.Prefix) {
	t.Helper()
	writeTestBytes(t, b, []byte(value), prefix)
}

func writeTestBytes(t *testing.T, b *bytes.Buffer, value []byte, prefix exchange.Prefix) {
	t.Helper()
	if err := writeTestBytesNoFatal(b, value, prefix); err != nil {
		t.Fatal(err)
	}
}
