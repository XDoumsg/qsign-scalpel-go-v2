package session

import (
	"context"
	"fmt"
	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/sign"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestManagerShareTokenReusesQQVersionSessionAndUpdatesEnv(t *testing.T) {
	manager := newTestManager(t, true, true)
	first, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		GUID:      "guid-a",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	second, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-b",
		GUID:      "guid-b",
		Qimei36:   "qimei-b",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("expected shared session for same QQ and version")
	}
	if second.Env.UIN != 10086 || second.Env.AndroidID != "android-b" || second.Env.GUID != "guid-b" {
		t.Fatalf("env not updated: %+v", second.Env)
	}
	globals := second.Globals()
	if globals["uin"] != "10086" || globals["guid"] != "guid-b" || globals["qimei36"] != "qimei-b" {
		t.Fatalf("globals not updated: %+v", globals)
	}
}

func TestManagerShareTokenSplitsSessionsByQQAndVersion(t *testing.T) {
	cfg := &config.Config{
		InitVersion:  "9.1.16",
		AutoRegister: true,
		ShareToken:   true,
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
	var created int
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		created++
		return newSignedSkeleton(opts.Env), nil
	}
	first, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		GUID:      "guid-a",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	sameQQVersion, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-b",
		GUID:      "guid-b",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	otherQQ, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10087,
		AndroidID: "android-c",
		GUID:      "guid-c",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	otherVersion, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-d",
		GUID:      "guid-d",
	}, "9.1.35")
	if err != nil {
		t.Fatal(err)
	}
	if sameQQVersion != first {
		t.Fatal("expected same QQ and same version to reuse the session")
	}
	if otherQQ == first {
		t.Fatal("expected a different QQ to use a different session")
	}
	if otherVersion == first {
		t.Fatal("expected a different version to use a different session")
	}
	if created != 3 {
		t.Fatalf("created = %d, want 3", created)
	}
}

func TestManagerFetchPersistsUpdatedRegisteredEnv(t *testing.T) {
	manager := newTestManager(t, true, true)
	first, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		GUID:      "guid-a",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	second, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-b",
		GUID:      "guid-b",
		Qimei36:   "qimei-b",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	third, err := manager.Fetch(context.Background(), env.Data{UIN: 10086}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	if first != second || second != third {
		t.Fatal("expected shared session")
	}
	if third.Env.AndroidID != "android-b" || third.Env.GUID != "guid-b" || third.Env.Qimei36 != "qimei-b" {
		t.Fatalf("registered env was not persisted: %+v", third.Env)
	}
}

func TestManagerShareTokenUsesProtocolCountPool(t *testing.T) {
	cfg := &config.Config{
		InitVersion:  "9.1.16",
		AutoRegister: true,
		ShareToken:   true,
		Protocols: []config.Protocol{
			{
				Version: "9.1.16",
				Path:    "library/9.1.16",
				Qua:     "V1_AND_SQ_9.1.16_8032_YYB_D",
				Count:   3,
			},
		},
	}
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	var created []*Session
	var createdMu sync.Mutex
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		sess := newSignedSkeleton(opts.Env)
		createdMu.Lock()
		created = append(created, sess)
		createdMu.Unlock()
		return sess, nil
	}
	first, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		GUID:      "guid-a",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	second, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-b",
		GUID:      "guid-b",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	third, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-c",
		GUID:      "guid-c",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	fourth, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-d",
		GUID:      "guid-d",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	createdMu.Lock()
	createdCount := len(created)
	createdMu.Unlock()
	if createdCount != 3 {
		t.Fatalf("created sessions = %d, want 3", createdCount)
	}
	if first == second || second == third || first == third {
		t.Fatal("expected first three shared-token fetches to use distinct pooled sessions")
	}
	if fourth != first {
		t.Fatal("expected round-robin to wrap to the first pooled session")
	}
}

func TestManagerAddWorkerExpandsWorkerVersionPool(t *testing.T) {
	manager := newTestManager(t, true, true)
	var created []*Session
	var createdMu sync.Mutex
	var warmed int
	var warmedMu sync.Mutex
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		sess := NewSkeleton(opts.Env)
		sess.signer = func(context.Context, sign.Request) (*sign.Result, error) {
			warmedMu.Lock()
			warmed++
			warmedMu.Unlock()
			return &sign.Result{Sign: []byte{0x01}}, nil
		}
		createdMu.Lock()
		created = append(created, sess)
		createdMu.Unlock()
		return sess, nil
	}
	total, err := manager.AddWorker(context.Background(), "9.1.16", 2)
	if err != nil {
		t.Fatal(err)
	}
	createdMu.Lock()
	createdCount := len(created)
	createdMu.Unlock()
	if total != 2 || createdCount != 2 {
		t.Fatalf("total=%d created=%d", total, createdCount)
	}
	warmedMu.Lock()
	warmedCount := warmed
	warmedMu.Unlock()
	if warmedCount != 2 {
		t.Fatalf("warmed sessions = %d, want 2", warmedCount)
	}
	if workerCount, err := manager.WorkerCount("9.1.16"); err != nil || workerCount != 2 {
		t.Fatalf("worker count=%d err=%v, want 2", workerCount, err)
	}
	createdMu.Lock()
	createdCount = len(created)
	createdMu.Unlock()
	if createdCount != 2 {
		t.Fatalf("AddWorker should only create requested workers, created=%d", createdCount)
	}
}

func TestManagerAddWorkerCreatesWorkersConcurrently(t *testing.T) {
	manager := newTestManager(t, true, true)
	started := make(chan struct{})
	release := make(chan struct{})
	var startedCount atomic.Int32
	manager.newSession = func(ctx context.Context, opts Options) (*Session, error) {
		if startedCount.Add(1) == 3 {
			close(started)
		}
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return newSignedSkeleton(opts.Env), nil
	}

	done := make(chan error, 1)
	go func() {
		total, err := manager.AddWorker(context.Background(), "9.1.16", 3)
		if err == nil && total != 3 {
			err = fmt.Errorf("total=%d, want 3", total)
		}
		done <- err
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatalf("started workers = %d, want 3 concurrent starts", startedCount.Load())
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("AddWorker did not finish")
	}
}

func TestManagerReapsIdleSessions(t *testing.T) {
	manager := newTestManager(t, true, false)
	manager.idleTTL = time.Second
	var created int
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		created++
		return newSignedSkeleton(opts.Env), nil
	}
	first, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		GUID:      "guid-a",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	if !manager.Contains(10086) {
		t.Fatal("expected uin registered before reap")
	}
	if removed := manager.reapIdle(time.Now().Add(2 * time.Second)); removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if manager.Contains(10086) {
		t.Fatal("expected uin registration removed after idle reap")
	}
	second, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		GUID:      "guid-a",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	if first == second || created != 2 {
		t.Fatalf("expected a new session after reap, created=%d", created)
	}
}

func TestManagerRecreatesClosedSession(t *testing.T) {
	manager := newTestManager(t, true, true)
	var created int
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		created++
		return newSignedSkeleton(opts.Env), nil
	}
	first, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		GUID:      "guid-a",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		GUID:      "guid-a",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	if second == first {
		t.Fatal("expected manager to recreate closed session")
	}
	if created != 2 {
		t.Fatalf("created = %d, want 2", created)
	}
}

func TestManagerConcurrentFetchCreatesQQVersionPoolOnce(t *testing.T) {
	cfg := &config.Config{
		InitVersion:  "9.1.16",
		AutoRegister: true,
		ShareToken:   true,
		Protocols: []config.Protocol{{
			Version: "9.1.16",
			Path:    "library/9.1.16",
			Qua:     "V1_AND_SQ_9.1.16_8032_YYB_D",
			Count:   2,
		}},
	}
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	created := 0
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		mu.Lock()
		created++
		mu.Unlock()
		time.Sleep(10 * time.Millisecond)
		return newSignedSkeleton(opts.Env), nil
	}

	const callers = 4
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		go func(i int) {
			_, err := manager.Fetch(context.Background(), env.Data{
				UIN:       10086,
				AndroidID: fmt.Sprintf("android-%d", i),
				GUID:      fmt.Sprintf("guid-%d", i),
			}, "9.1.16")
			errs <- err
		}(i)
	}
	for i := 0; i < callers; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if created != 2 {
		t.Fatalf("created = %d, want one QQ+version pool of 2", created)
	}
}
