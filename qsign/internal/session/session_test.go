package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/exchange"
	"qsign/internal/qq"
	"qsign/internal/sign"
)

func TestRequestWithDefaults(t *testing.T) {
	envData := env.Data{Protocol: config.Protocol{Qua: "test-qua"}}
	req := RequestWithDefaults(envData, sign.Request{})
	if req.Qua != "test-qua" {
		t.Fatalf("Qua = %q", req.Qua)
	}
	if req.Cmd != "wtlogin.login" {
		t.Fatalf("Cmd = %q", req.Cmd)
	}
	if len(req.Buffer) != 6 || req.Buffer[0] != 0x0A || req.Buffer[5] != 0x0F {
		t.Fatalf("Buffer = %x", req.Buffer)
	}
	if req.Seq != 10001 {
		t.Fatalf("Seq = %d", req.Seq)
	}
	if req.UIN != "1911085102" {
		t.Fatalf("UIN = %q", req.UIN)
	}
}

func TestByteDataWithDefaults(t *testing.T) {
	envData := env.Data{GUID: "guid-a"}
	req := byteDataWithDefaults(envData, qq.ByteDataRequest{})
	if req.UIN != "1911085102" {
		t.Fatalf("UIN = %q", req.UIN)
	}
	if req.Data != "wtlogin.login" {
		t.Fatalf("Data = %q", req.Data)
	}
	if !bytes.Equal(req.Salt, []byte{0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F}) {
		t.Fatalf("Salt = %x", req.Salt)
	}
	if req.GUID != "guid-a" {
		t.Fatalf("GUID = %q", req.GUID)
	}
}

func TestSessionSignHonorsCanceledContext(t *testing.T) {
	sess := NewSkeleton(env.Data{Protocol: config.Protocol{Qua: "test-qua"}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := sess.Sign(ctx, sign.Request{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestSessionBorrowTimesOut(t *testing.T) {
	oldBorrowTimeout := sessionBorrowTimeout
	defer func() { sessionBorrowTimeout = oldBorrowTimeout }()
	sessionBorrowTimeout = 20 * time.Millisecond

	sess := NewSkeleton(env.Data{Protocol: config.Protocol{Qua: "test-qua"}})
	if err := sess.acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer sess.release()

	start := time.Now()
	_, err := sess.Sign(context.Background(), sign.Request{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed < sessionBorrowTimeout {
		t.Fatalf("elapsed = %s, want at least borrow timeout", elapsed)
	}
}

func TestSessionTaskTimeoutAbandonsSessionWithoutBlocking(t *testing.T) {
	oldTaskTimeout := sessionTaskTimeout
	defer func() { sessionTaskTimeout = oldTaskTimeout }()
	sessionTaskTimeout = 20 * time.Millisecond

	started := make(chan struct{})
	release := make(chan struct{})
	sess := NewSkeleton(env.Data{Protocol: config.Protocol{Qua: "test-qua"}})
	sess.signer = func(ctx context.Context, req sign.Request) (*sign.Result, error) {
		close(started)
		<-release
		return &sign.Result{Sign: []byte{0x01}}, nil
	}

	_, err := sess.Sign(context.Background(), sign.Request{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context deadline exceeded", err)
	}
	select {
	case <-started:
	default:
		t.Fatal("signer did not start")
	}
	if !sess.IsClosed() {
		t.Fatal("expected timed-out session to be closed")
	}
	select {
	case sess.serial <- struct{}{}:
		t.Fatal("expected timed-out operation to keep the serial slot until it exits")
	default:
	}
	close(release)
	time.Sleep(20 * time.Millisecond)
	select {
	case sess.serial <- struct{}{}:
		sess.release()
	default:
		t.Fatal("expected serial slot to release after operation exits")
	}
}

func TestSessionWarmupUsesSeparateTimeout(t *testing.T) {
	oldTaskTimeout := sessionTaskTimeout
	oldWarmupTimeout := sessionWarmupTimeout
	defer func() {
		sessionTaskTimeout = oldTaskTimeout
		sessionWarmupTimeout = oldWarmupTimeout
	}()
	sessionTaskTimeout = 10 * time.Millisecond
	sessionWarmupTimeout = 100 * time.Millisecond

	sess := NewSkeleton(env.Data{Protocol: config.Protocol{Qua: "test-qua"}})
	err := sess.withSerialTimeout(context.Background(), sessionWarmupTimeout, func() error {
		time.Sleep(30 * time.Millisecond)
		return nil
	})
	if err != nil {
		t.Fatalf("warmup err = %v", err)
	}
	if sess.IsClosed() {
		t.Fatal("expected warmup to keep session open")
	}
}

func TestSessionCloseIfIdleSkipsBusySession(t *testing.T) {
	sess := NewSkeleton(env.Data{Protocol: config.Protocol{Qua: "test-qua"}})
	if err := sess.acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	closed, err := sess.CloseIfIdle()
	if err != nil {
		t.Fatal(err)
	}
	if closed {
		t.Fatal("expected busy session to stay open")
	}
	sess.release()
	closed, err = sess.CloseIfIdle()
	if err != nil {
		t.Fatal(err)
	}
	if !closed {
		t.Fatal("expected idle session to close")
	}
}

func TestSessionInitSafeModeSkeletonNoop(t *testing.T) {
	sess := NewSkeleton(env.Data{Protocol: config.Protocol{Qua: "test-qua"}})
	if err := sess.InitSafeMode(context.Background(), true); err != nil {
		t.Fatalf("InitSafeMode(true) = %v", err)
	}
	if err := sess.InitSafeMode(context.Background(), false); err != nil {
		t.Fatalf("InitSafeMode(false) = %v", err)
	}
}

func TestSessionDispatchEventSkeletonNoop(t *testing.T) {
	sess := NewSkeleton(env.Data{Protocol: config.Protocol{Qua: "test-qua"}})
	if err := sess.DispatchEvent(context.Background(), "Kicked", "10086"); err != nil {
		t.Fatalf("DispatchEvent = %v", err)
	}
}

func TestSessionChannelProxySkeletonNoop(t *testing.T) {
	sess := NewSkeleton(env.Data{Protocol: config.Protocol{Qua: "test-qua"}})
	if err := sess.SetChannelProxy(context.Background()); err != nil {
		t.Fatalf("SetChannelProxy = %v", err)
	}
	if err := sess.SetCmdWhiteListChangeCallback(context.Background()); err != nil {
		t.Fatalf("SetCmdWhiteListChangeCallback = %v", err)
	}
}

func TestSessionDtnInitSkeletonNoop(t *testing.T) {
	sess := NewSkeleton(env.Data{Protocol: config.Protocol{Qua: "test-qua"}})
	if err := sess.InitDtnLog(context.Background()); err != nil {
		t.Fatalf("InitDtnLog = %v", err)
	}
	if err := sess.InitDtnContext(context.Background()); err != nil {
		t.Fatalf("InitDtnContext = %v", err)
	}
	if err := sess.InitDtnUin(context.Background(), "10086"); err != nil {
		t.Fatalf("InitDtnUin = %v", err)
	}
}

func TestSessionInitFacadeSkeletonNoop(t *testing.T) {
	sess := NewSkeleton(env.Data{Protocol: config.Protocol{Qua: "test-qua"}})
	if err := sess.QSecDoSomething(context.Background()); err != nil {
		t.Fatalf("QSecDoSomething = %v", err)
	}
	if err := sess.InitReport(context.Background()); err != nil {
		t.Fatalf("InitReport = %v", err)
	}
}

func TestSessionGlobalsMirrorKotlinSessionSetup(t *testing.T) {
	sess := NewSkeleton(env.Data{
		UIN:     10086,
		GUID:    "ABCDEF1234",
		Qimei36: "QIMEI-UPPER",
	})
	globals := sess.Globals()
	if globals["guid"] != "abcdef1234" || globals["qimei36"] != "qimei-upper" {
		t.Fatalf("globals = %+v", globals)
	}
	if err := sess.SetEnv(context.Background(), env.Data{
		UIN:     10087,
		GUID:    "FACEFEED",
		Qimei36: "Q36-MIXED",
	}); err != nil {
		t.Fatal(err)
	}
	globals = sess.Globals()
	if globals["guid"] != "facefeed" || globals["qimei36"] != "q36-mixed" || globals["uin"] != "10087" {
		t.Fatalf("updated globals = %+v", globals)
	}
}

func TestSessionExchangeClientUsesEnvAndReserveBuilder(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	sess := NewSkeleton(env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		Protocol: config.Protocol{
			AppID: 537253687,
		},
	})
	sess.signer = func(_ context.Context, req sign.Request) (*sign.Result, error) {
		if req.Cmd != "wtlogin.login" || req.Seq != 0x10000 || req.UIN != "10086" || !bytes.Equal(req.Buffer, []byte{0x0a, 0x0b}) {
			t.Fatalf("sign request = %+v buffer=%x", req, req.Buffer)
		}
		return &sign.Result{
			Sign:  []byte{0x01, 0x02},
			Token: []byte{0x03},
			Extra: []byte{0x04},
		}, nil
	}

	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		frame, err := readTestFrame(conn)
		if err != nil {
			serverDone <- err
			return
		}
		service, err := parseTestOutgoingServiceFrame(frame)
		if err != nil {
			serverDone <- err
			return
		}
		header, payload, err := exchange.ParseSSORequest(service)
		if err != nil {
			serverDone <- err
			return
		}
		t.Logf("server received session exchange request seq=%d appID=%d cmd=%s androidID=%s payload=%x reserve=%x",
			header.Sequence, header.AppID, header.Command, header.AndroidID, payload, header.Reserve)
		if header.AppID != 537253687 || header.AndroidID != "android-a" || header.Command != "wtlogin.login" {
			serverDone <- unexpectedTestError{"header", header}
			return
		}
		if !bytes.Equal(payload, []byte{0x0a, 0x0b}) {
			serverDone <- unexpectedTestError{"payload", payload}
			return
		}
		fields := decodeFields(t, header.Reserve)
		assertVarint(t, fields, 11, 2052)
		nested := fields[24]
		if len(nested) != 3 {
			serverDone <- unexpectedTestError{"reserve tag 24 count", len(nested)}
			return
		}
		assertBytes(t, decodeFields(t, nested[0].bytes), 1, []byte{0x01, 0x02})
		assertBytes(t, decodeFields(t, nested[1].bytes), 2, []byte{0x03})
		assertBytes(t, decodeFields(t, nested[2].bytes), 3, []byte{0x04})

		responseService := buildTestSSOResponseService(t, header.Sequence, 0, header.Command, []byte{0xca, 0xfe})
		responseFrame, err := exchange.BuildIncomingEncryptedServiceFrame(responseService)
		if err != nil {
			serverDone <- err
			return
		}
		_, err = conn.Write(responseFrame)
		serverDone <- err
	}()

	client := sess.ExchangeClient(exchange.ClientOptions{
		Addr:       listener.Addr().String(),
		Sequence:   0x10000,
		WriteLimit: time.Second,
	})
	defer client.Disconnect()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := client.Send(ctx, "wtlogin.login", []byte{0x0a, 0x0b})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("session exchange received response seq=%d ret=%d cmd=%s response=%x extra=%q",
		resp.Sequence, resp.RetCode, resp.Command, resp.Response, resp.Extra)
	if resp.Sequence != 0x10000 || !bytes.Equal(resp.Response, []byte{0xca, 0xfe}) {
		t.Fatalf("response = %+v payload=%x", resp, resp.Response)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestNewManagerRequiresConfig(t *testing.T) {
	_, err := NewManager(ManagerOptions{})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestManagerFetchRequiresRegistrationWhenAutoRegisterDisabled(t *testing.T) {
	manager := newTestManager(t, false, false)
	_, err := manager.Fetch(context.Background(), env.Data{UIN: 10086}, "9.1.16")
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("err = %v, want ErrSessionNotFound", err)
	}
}

func TestManagerFetchAutoRegisterRequiresDeviceKeys(t *testing.T) {
	manager := newTestManager(t, true, false)
	_, err := manager.Fetch(context.Background(), env.Data{UIN: 10086}, "9.1.16")
	if !errors.Is(err, ErrMissingKey) {
		t.Fatalf("err = %v, want ErrMissingKey", err)
	}
}

func TestManagerFetchInvalidVersion(t *testing.T) {
	manager := newTestManager(t, true, false)
	_, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		GUID:      "guid-a",
	}, "missing")
	if !errors.Is(err, ErrInvalidVersion) {
		t.Fatalf("err = %v, want ErrInvalidVersion", err)
	}
}

func TestManagerRegisterTracksUIN(t *testing.T) {
	manager := newTestManager(t, false, false)
	sess, err := manager.Register(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		GUID:      "guid-a",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	if sess == nil {
		t.Fatal("expected session")
	}
	if !manager.Contains(10086) {
		t.Fatal("expected registered uin")
	}
	if err := manager.CloseUIN(10086); err != nil {
		t.Fatal(err)
	}
	if manager.Contains(10086) {
		t.Fatal("expected uin removed")
	}
}

func TestManagerStatusReportsSessionPools(t *testing.T) {
	manager := newTestManager(t, true, true)
	manager.maxSession = 30
	manager.idleTTL = 10 * time.Minute
	manager.maxAgeTTL = 45 * time.Minute

	sess, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		GUID:      "guid-a",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer sess.release()

	status := manager.Status()
	if status.Total != 1 || status.MaxSessionCount != 30 || !status.ShareToken {
		t.Fatalf("status = %+v", status)
	}
	if status.IdleTimeoutSeconds != 600 || status.MaxAgeSeconds != 2700 {
		t.Fatalf("ttl status = %+v", status)
	}
	if len(status.Pools) != 1 {
		t.Fatalf("pools = %+v", status.Pools)
	}
	pool := status.Pools[0]
	if pool.UIN != 10086 || pool.Version != "9.1.16" || pool.Count != 1 || pool.Busy != 1 || pool.Idle != 0 {
		t.Fatalf("pool = %+v", pool)
	}
	if len(pool.Sessions) != 1 || !pool.Sessions[0].Busy || pool.Sessions[0].Closed {
		t.Fatalf("sessions = %+v", pool.Sessions)
	}
}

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
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		sess := newSignedSkeleton(opts.Env)
		created = append(created, sess)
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
	if len(created) != 3 {
		t.Fatalf("created sessions = %d, want 3", len(created))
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
		list[0].lastUsed = time.Now().Add(-2 * time.Second)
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
		list[0].lastUsed = time.Now().Add(-2 * time.Second)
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
		list[0].lastUsed = time.Now().Add(-2 * time.Second)
	}
	if list := manager.sessions[key{UIN: 10087, Version: "9.1.35"}]; len(list) > 0 {
		list[0].lastUsed = time.Now().Add(-2 * time.Second)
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

func writeTestBytesNoFatal(b *bytes.Buffer, value []byte, prefix exchange.Prefix) error {
	length := len(value)
	if prefix&exchange.PrefixIncludeLength != 0 {
		length += prefixLength(prefix)
	}
	if err := writeTestLength(b, length, prefix); err != nil {
		return err
	}
	_, err := b.Write(value)
	return err
}

func discardTestBytes(r *bytes.Reader, prefix exchange.Prefix) error {
	length, err := readTestLength(r, prefix)
	if err != nil {
		return err
	}
	if prefix&exchange.PrefixIncludeLength != 0 {
		length -= prefixLength(prefix)
	}
	if length < 0 || length > r.Len() {
		return io.ErrUnexpectedEOF
	}
	_, err = r.Seek(int64(length), io.SeekCurrent)
	return err
}

func readTestLength(r *bytes.Reader, prefix exchange.Prefix) (int, error) {
	switch prefixLength(prefix) {
	case 0:
		return 0, nil
	case 1:
		b, err := r.ReadByte()
		return int(b), err
	case 2:
		var buf [2]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return 0, err
		}
		return int(binary.BigEndian.Uint16(buf[:])), nil
	case 4:
		v, err := readTestInt32(r)
		return int(v), err
	default:
		return 0, nil
	}
}

func readTestInt32(r io.Reader) (int32, error) {
	var buf [4]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return 0, err
	}
	return int32(binary.BigEndian.Uint32(buf[:])), nil
}

func writeTestLength(b *bytes.Buffer, length int, prefix exchange.Prefix) error {
	switch prefixLength(prefix) {
	case 0:
		return nil
	case 1:
		return b.WriteByte(byte(length))
	case 2:
		var buf [2]byte
		binary.BigEndian.PutUint16(buf[:], uint16(length))
		_, err := b.Write(buf[:])
		return err
	case 4:
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], uint32(length))
		_, err := b.Write(buf[:])
		return err
	default:
		return nil
	}
}

func prefixLength(prefix exchange.Prefix) int {
	return (int(prefix) & 0b1110) >> 1
}

func writeTestInt32(b *bytes.Buffer, value int32) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], uint32(value))
	b.Write(buf[:])
}

type unexpectedTestError struct {
	name  string
	value any
}

func (e unexpectedTestError) Error() string {
	return "unexpected " + e.name
}

type decodedTestField struct {
	wire   uint64
	varint uint64
	bytes  []byte
}

func decodeFields(t *testing.T, data []byte) map[int][]decodedTestField {
	t.Helper()
	out := map[int][]decodedTestField{}
	for len(data) > 0 {
		key, n := readTestVarint(data)
		if n == 0 {
			t.Fatalf("bad varint in %x", data)
		}
		data = data[n:]
		tag := int(key >> 3)
		wire := key & 7
		field := decodedTestField{wire: wire}
		switch wire {
		case 0:
			value, n := readTestVarint(data)
			if n == 0 {
				t.Fatal("bad varint value")
			}
			field.varint = value
			data = data[n:]
		case 2:
			size, n := readTestVarint(data)
			if n == 0 {
				t.Fatal("bad bytes size")
			}
			data = data[n:]
			if len(data) < int(size) {
				t.Fatalf("bytes size %d > remaining %d", size, len(data))
			}
			field.bytes = append([]byte(nil), data[:size]...)
			data = data[size:]
		default:
			t.Fatalf("unsupported wire type %d", wire)
		}
		out[tag] = append(out[tag], field)
	}
	return out
}

func readTestVarint(data []byte) (uint64, int) {
	var value uint64
	for i, b := range data {
		value |= uint64(b&0x7f) << (7 * i)
		if b < 0x80 {
			return value, i + 1
		}
	}
	return 0, 0
}

func assertVarint(t *testing.T, fields map[int][]decodedTestField, tag int, want uint64) {
	t.Helper()
	values := fields[tag]
	if len(values) == 0 {
		t.Fatalf("missing tag %d", tag)
	}
	if values[0].wire != 0 || values[0].varint != want {
		t.Fatalf("tag %d = wire %d value %d", tag, values[0].wire, values[0].varint)
	}
}

func assertBytes(t *testing.T, fields map[int][]decodedTestField, tag int, want []byte) {
	t.Helper()
	values := fields[tag]
	if len(values) == 0 {
		t.Fatalf("missing tag %d", tag)
	}
	if values[0].wire != 2 || !bytes.Equal(values[0].bytes, want) {
		t.Fatalf("tag %d = wire %d bytes %x", tag, values[0].wire, values[0].bytes)
	}
}
