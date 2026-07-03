package session

import (
	"bytes"
	"context"
	"errors"
	"net"
	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/exchange"
	"qsign/internal/qq"
	"qsign/internal/sign"
	"testing"
	"time"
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

func TestManagerUINZeroUsesClientIPInSessionKey(t *testing.T) {
	manager := newTestManager(t, true, true)
	var created int
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		created++
		return NewSkeleton(opts.Env), nil
	}

	first, err := manager.Fetch(context.Background(), env.Data{
		UIN:       0,
		AndroidID: "android-a",
		GUID:      "guid-a",
		ClientIP:  "203.0.113.10",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	sameIP, err := manager.Fetch(context.Background(), env.Data{
		UIN:       0,
		AndroidID: "android-a",
		GUID:      "guid-a",
		ClientIP:  "203.0.113.10",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	otherIP, err := manager.Fetch(context.Background(), env.Data{
		UIN:       0,
		AndroidID: "android-b",
		GUID:      "guid-b",
		ClientIP:  "203.0.113.11",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	if sameIP != first {
		t.Fatal("expected UIN 0 session to be reused for the same client IP")
	}
	if otherIP == first {
		t.Fatal("expected UIN 0 session to be isolated by client IP")
	}
	if created != 2 {
		t.Fatalf("created = %d, want 2", created)
	}
	status := manager.Status()
	if len(status.Pools) != 2 {
		t.Fatalf("pools = %+v", status.Pools)
	}
	ips := map[string]bool{}
	for _, pool := range status.Pools {
		ips[pool.ClientIP] = true
	}
	if !ips["203.0.113.10"] || !ips["203.0.113.11"] {
		t.Fatalf("pool client IPs = %+v", status.Pools)
	}
}

func TestManagerSessionKeyUsesUINVersionAndIP(t *testing.T) {
	manager := newTestManager(t, true, false)
	var created int
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		created++
		return NewSkeleton(opts.Env), nil
	}

	first, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		GUID:      "guid-a",
		ClientIP:  "203.0.113.10",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	sameKey, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-b",
		GUID:      "guid-b",
		ClientIP:  "203.0.113.10",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	otherIP, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-c",
		GUID:      "guid-c",
		ClientIP:  "203.0.113.11",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}

	if sameKey != first {
		t.Fatal("expected session to be reused for the same UIN, version, and client IP")
	}
	if otherIP == first {
		t.Fatal("expected session to be isolated by client IP")
	}
	if created != 2 {
		t.Fatalf("created = %d, want 2", created)
	}
	status := manager.Status()
	if len(status.Pools) != 2 {
		t.Fatalf("pools = %+v", status.Pools)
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
