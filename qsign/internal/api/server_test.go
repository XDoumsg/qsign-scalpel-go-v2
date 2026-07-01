package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"qsign/internal/channel"
	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/exchange"
	"qsign/internal/qq"
	"qsign/internal/session"
	"qsign/internal/sign"
	"qsign/internal/stats"
)

type fakeSession struct {
	signReq   sign.Request
	energyReq qq.EnergyRequest
	byteReq   qq.ByteDataRequest
	xwUIN     string
}

func (f *fakeSession) Sign(_ context.Context, req sign.Request) (*sign.Result, error) {
	f.signReq = req
	return &sign.Result{
		Sign:  []byte{0x01, 0x02},
		Extra: []byte{0x03},
		Token: []byte{0x04, 0x05},
	}, nil
}

func (f *fakeSession) Energy(_ context.Context, req qq.EnergyRequest) ([]byte, error) {
	f.energyReq = req
	return []byte{0xca, 0xfe}, nil
}

func (f *fakeSession) GetEst(context.Context) ([]byte, error) {
	return []byte{0x0e, 0x57}, nil
}

func (f *fakeSession) GetXwDebugID(_ context.Context, uin string) ([]byte, error) {
	f.xwUIN = uin
	return []byte{0x0d, 0xeb, 0x09}, nil
}

func (f *fakeSession) ByteData(_ context.Context, req qq.ByteDataRequest) ([]byte, error) {
	f.byteReq = req
	return []byte{0xbd}, nil
}

func (f *fakeSession) CmdWhiteList(context.Context) ([]string, error) {
	return []string{"wtlogin.login", "OidbSvc.0x758"}, nil
}

func TestSignAcceptsJSONAndFetchesSession(t *testing.T) {
	fake := &fakeSession{}
	var gotEnv env.Data
	var gotVersion string
	server := New(func(_ context.Context, envData env.Data, version string) (Session, error) {
		gotEnv = envData
		gotVersion = version
		return fake, nil
	})

	body := `{"uin":10086,"android_id":"android-a","guid":"guid-a","version":"9.1.16","cmd":"wtlogin.login","buffer":"0a0b","seq":4096,"signUin":"1911085102"}`
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sign", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	var out response
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Code != 0 {
		t.Fatalf("response = %+v", out)
	}
	data := out.Data.(map[string]any)
	if data["sign"] != "0102" || data["extra"] != "03" || data["token"] != "0405" {
		t.Fatalf("data = %+v", data)
	}
	if data["o3did"] != "\x04\x05" {
		t.Fatalf("o3did = %+v", data["o3did"])
	}
	if _, ok := data["requestCallback"]; !ok {
		t.Fatalf("missing requestCallback in data = %+v", data)
	}
	if _, ok := data["bit"]; !ok {
		t.Fatalf("missing bit in data = %+v", data)
	}
	if _, ok := data["o3"]; ok {
		t.Fatalf("unexpected o3 in data = %+v", data)
	}
	if _, ok := data["bitVal"]; ok {
		t.Fatalf("unexpected bitVal in data = %+v", data)
	}
	timing, ok := data["timing"].(map[string]any)
	if !ok {
		t.Fatalf("missing timing in data = %+v", data)
	}
	for _, key := range []string{"total_ms", "fetch_ms", "sign_ms", "callback_ms", "resign_ms", "pack_ms", "callback_count"} {
		if _, ok := timing[key]; !ok {
			t.Fatalf("missing timing.%s in data = %+v", key, timing)
		}
	}
	if data["version"] != "9.1.16" {
		t.Fatalf("version = %+v", data["version"])
	}
	if gotEnv.UIN != 10086 || gotEnv.AndroidID != "android-a" || gotEnv.GUID != "guid-a" || gotVersion != "9.1.16" {
		t.Fatalf("env=%+v version=%q", gotEnv, gotVersion)
	}
	if fake.signReq.Cmd != "wtlogin.login" || fake.signReq.Seq != 4096 || fake.signReq.UIN != "10086" || !bytes.Equal(fake.signReq.Buffer, []byte{0x0a, 0x0b}) {
		t.Fatalf("sign request = %+v buffer=%x", fake.signReq, fake.signReq.Buffer)
	}
}

type fakeSessionController struct {
	addVersion  string
	addCount    int
	initVersion string
	workers     map[string]int
	contains    bool
	registered  env.Data
	status      session.Status
}

func (f *fakeSessionController) AddWorker(_ context.Context, version string, count int) (int, error) {
	f.addVersion = version
	f.addCount = count
	return 7, nil
}

func (f *fakeSessionController) Init(_ context.Context, version string) (int, error) {
	f.initVersion = version
	return 3, nil
}

func (f *fakeSessionController) Register(_ context.Context, envData env.Data, _ string) (*session.Session, error) {
	f.registered = envData
	f.contains = true
	return nil, nil
}

func (f *fakeSessionController) Contains(int64) bool {
	return f.contains
}

func (f *fakeSessionController) WorkerCount(version string) (int, error) {
	if f.workers == nil {
		return 0, nil
	}
	return f.workers[version], nil
}

func (f *fakeSessionController) Status() session.Status {
	return f.status
}

func TestSessionControlRoutes(t *testing.T) {
	controller := &fakeSessionController{}
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	server.Sessions = controller

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/add_worker", strings.NewReader(`{"version":"9.1.55","count":2}`))
	req.Header.Set("Content-Type", "application/json")
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), `"data":7`) {
		t.Fatalf("add_worker status=%d body=%s", resp.Code, resp.Body.String())
	}
	if controller.addVersion != "9.1.55" || controller.addCount != 2 {
		t.Fatalf("add worker args version=%s count=%d", controller.addVersion, controller.addCount)
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/init?version=9.1.55", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), `"data":3`) {
		t.Fatalf("init status=%d body=%s", resp.Code, resp.Body.String())
	}
	if controller.initVersion != "9.1.55" {
		t.Fatalf("init version=%s", controller.initVersion)
	}
}

func TestIndexReportsProtocolsAndWorkerCounts(t *testing.T) {
	controller := &fakeSessionController{workers: map[string]int{"9.1.55": 5}}
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	server.Config = &config.Config{
		Protocols: []config.Protocol{{
			Version: "9.1.55",
			Count:   1,
			Qua:     "qua-a",
		}},
	}
	server.Sessions = controller

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	var out response
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	data := out.Data.(map[string]any)
	if data["version"] != "qsign-web" || data["counter"].(float64) != 0 {
		t.Fatalf("data = %+v", data)
	}
	protocols := data["protocol"].([]any)
	first := protocols[0].(map[string]any)
	if first["version"] != "9.1.55" || first["count"].(float64) != 5 {
		t.Fatalf("protocol = %+v", first)
	}
}

func TestSessionStatusRoute(t *testing.T) {
	controller := &fakeSessionController{
		status: session.Status{
			Total:              2,
			MaxSessionCount:    30,
			RegisteredUINCount: 1,
			Pools: []session.PoolStatus{{
				UIN:     10086,
				Version: "9.1.55",
				Count:   2,
				Idle:    1,
				Busy:    1,
			}},
		},
	}
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	server.APIKey = "secret"
	server.Sessions = controller

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/session_status?key=secret", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	var out response
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	data := out.Data.(map[string]any)
	sessionData := data["session"].(map[string]any)
	if sessionData["total"].(float64) != 2 || sessionData["max_session_count"].(float64) != 30 {
		t.Fatalf("data = %+v", data)
	}
	pools := sessionData["pools"].([]any)
	first := pools[0].(map[string]any)
	if first["uin"].(float64) != 10086 || first["version"] != "9.1.55" || first["busy"].(float64) != 1 {
		t.Fatalf("pool = %+v", first)
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/sessions", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusForbidden {
		t.Fatalf("missing key status=%d body=%s", resp.Code, resp.Body.String())
	}
}

func TestStatsRoutesAggregateRequests(t *testing.T) {
	collector := newTestStatsCollector(t)
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	server.APIKey = "secret"
	server.Stats = collector

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sign", strings.NewReader(`{"key":"secret","uin":10086,"version":"9.1.55","cmd":"wtlogin.login","seq":1,"buffer":"0a0b"}`))
	req.Header.Set("Content-Type", "application/json")
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("sign status=%d body=%s", resp.Code, resp.Body.String())
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/stats?key=secret&route=/sign", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("stats status=%d body=%s", resp.Code, resp.Body.String())
	}
	var out response
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	rows := out.Data.([]any)
	if len(rows) != 1 {
		t.Fatalf("stats rows = %+v", rows)
	}
	first := rows[0].(map[string]any)
	if first["route"] != "/sign" || first["count"].(float64) != 1 || first["code"].(float64) != 0 {
		t.Fatalf("stats row = %+v", first)
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/stats/users?key=secret&uin=10086&version=9.1.55", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("user stats status=%d body=%s", resp.Code, resp.Body.String())
	}
	out = response{}
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	userRows := out.Data.([]any)
	if len(userRows) != 1 {
		t.Fatalf("user rows = %+v", userRows)
	}
	user := userRows[0].(map[string]any)
	if user["uin"].(float64) != 10086 || user["version"] != "9.1.55" || user["route"] != "/sign" {
		t.Fatalf("user row = %+v", user)
	}
}

func TestStatsSkipsHealthByDefault(t *testing.T) {
	collector := newTestStatsCollector(t)
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	server.APIKey = "secret"
	server.Stats = collector

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("health status=%d body=%s", resp.Code, resp.Body.String())
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/stats?key=secret&route=/health", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("stats status=%d body=%s", resp.Code, resp.Body.String())
	}
	var out response
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if rows := out.Data.([]any); len(rows) != 0 {
		t.Fatalf("health should not be tracked, rows=%+v", rows)
	}
}

func TestStatsHTMLRoute(t *testing.T) {
	collector := newTestStatsCollector(t)
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	server.APIKey = "secret"
	server.Stats = collector
	collector.Record(stats.Record{Route: "/sign", Method: "POST", Status: 200, Code: 0, ElapsedMS: 12, UIN: 10086, Version: "9.1.55", HasUser: true})

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/stats.html?key=secret&uin=10086&version=9.1.55&period=24h", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	if !strings.Contains(resp.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("content-type=%q", resp.Header().Get("Content-Type"))
	}
	body := resp.Body.String()
	for _, want := range []string{"QSign Stats", "/sign", "10086", "9.1.55", "request trend", "24h"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in body=%s", want, body)
		}
	}
}

func TestRegisterRoute(t *testing.T) {
	controller := &fakeSessionController{}
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	server.Config = &config.Config{
		Key: "secret",
		Protocols: []config.Protocol{{
			Version: "9.1.55",
			Qua:     "qua-a",
		}},
	}
	server.Sessions = controller

	body := `{"uin":10086,"android_id":"ANDROID","guid":"ABCDEF","qimei36":"QIMEI","key":"secret","version":"9.1.55"}`
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), "Instance loaded successfully.") {
		t.Fatalf("register status=%d body=%s", resp.Code, resp.Body.String())
	}
	if controller.registered.UIN != 10086 || controller.registered.AndroidID != "ANDROID" || controller.registered.GUID != "abcdef" || controller.registered.Qimei36 != "qimei" {
		t.Fatalf("registered = %+v", controller.registered)
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), "already loaded an instance") {
		t.Fatalf("repeat status=%d body=%s", resp.Code, resp.Body.String())
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(`{"uin":10086,"android_id":"a","guid":"g","qimei36":"q","key":"bad","version":"9.1.55"}`))
	req.Header.Set("Content-Type", "application/json")
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusForbidden {
		t.Fatalf("wrong key status=%d body=%s", resp.Code, resp.Body.String())
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(`{"uin":10086,"android_id":"a","guid":"g","key":"secret","version":"9.1.55"}`))
	req.Header.Set("Content-Type", "application/json")
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusBadRequest || !strings.Contains(resp.Body.String(), "Lack of param qimei36") {
		t.Fatalf("missing qimei36 status=%d body=%s", resp.Code, resp.Body.String())
	}
}

func newTestStatsCollector(t *testing.T) *stats.Collector {
	t.Helper()
	collector, err := stats.Open(stats.Options{
		Config: config.StatsConfig{
			Enable:               true,
			Path:                 "stats.sqlite",
			RetentionDays:        14,
			FlushIntervalSeconds: 3600,
			MaxDBSizeMB:          64,
		},
		BaseDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := collector.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
	return collector
}

func TestRequestTimeoutParamOverridesServerDefault(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	server.Timeout = 1
	values := map[string]string{"timeout": "60"}
	ctx, cancel := server.context(httptest.NewRequest(http.MethodGet, "/sign?timeout=60", nil), values)
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("missing deadline")
	}
	remaining := time.Until(deadline)
	if remaining < 55*time.Second {
		t.Fatalf("deadline remaining = %s, want timeout query override near 60s", remaining)
	}
}

type callbackSession struct {
	fakeSession
	signCalls      int
	packets        []channel.SsoPacket
	clearCalls     int
	setCalls       int
	nativeCmd      string
	nativeData     []byte
	nativeCallback int64
}

func (f *callbackSession) Sign(ctx context.Context, req sign.Request) (*sign.Result, error) {
	f.signCalls++
	if f.signCalls == 1 {
		f.packets = []channel.SsoPacket{
			{Cmd: "trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey", DataHex: "0a0b", CallbackID: 42},
			{Cmd: "wtlogin.login", DataHex: "ff", CallbackID: 99},
		}
		return &sign.Result{Sign: []byte{0x01}, Extra: []byte{0x02}, Token: []byte{0x03}}, nil
	}
	f.packets = []channel.SsoPacket{
		{Cmd: "trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Establish", DataHex: "0c0d", CallbackID: 43},
		{Cmd: "wtlogin.login", DataHex: "ee", CallbackID: 100},
	}
	return &sign.Result{Sign: []byte{0xaa}, Extra: []byte{0xbb}, Token: []byte{0xcc}}, nil
}

func (f *callbackSession) Packets() []channel.SsoPacket {
	out := make([]channel.SsoPacket, len(f.packets))
	copy(out, f.packets)
	return out
}

func (f *callbackSession) ClearPackets() {
	f.clearCalls++
	f.packets = nil
}

func (f *callbackSession) SetPackets(packets []channel.SsoPacket) {
	f.setCalls++
	f.packets = append([]channel.SsoPacket(nil), packets...)
}

func (f *callbackSession) OnNativeReceive(_ context.Context, cmd string, data []byte, callbackID int64) error {
	f.nativeCmd = cmd
	f.nativeData = data
	f.nativeCallback = callbackID
	return nil
}

type fakePacketSender struct {
	sentCmd  string
	sentBody []byte
	closed   bool
}

func (f *fakePacketSender) Send(_ context.Context, command string, payload []byte) (exchange.SSOResponse, error) {
	f.sentCmd = command
	f.sentBody = append([]byte(nil), payload...)
	return exchange.SSOResponse{
		RetCode:  0,
		Command:  command,
		Response: []byte{0xca, 0xfe},
		Sequence: 0x10000,
	}, nil
}

func (f *fakePacketSender) Disconnect() error {
	f.closed = true
	return nil
}

func TestSignProcessesECDHCallbackAndResigns(t *testing.T) {
	fake := &callbackSession{}
	sender := &fakePacketSender{}
	server := New(func(_ context.Context, _ env.Data, _ string) (Session, error) {
		return fake, nil
	})
	server.ExchangeClient = func(Session, exchange.ClientOptions) packetSender {
		return sender
	}

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sign", strings.NewReader(`{"uin":10086,"version":"9.1.55","cmd":"wtlogin.login","seq":1,"buffer":"0a0b"}`))
	req.Header.Set("Content-Type", "application/json")
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	if fake.signCalls != 2 {
		t.Fatalf("sign calls = %d", fake.signCalls)
	}
	if fake.clearCalls != 0 {
		t.Fatalf("clear calls = %d", fake.clearCalls)
	}
	if fake.setCalls != 2 {
		t.Fatalf("set calls = %d", fake.setCalls)
	}
	if sender.sentCmd != "trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey" || !bytes.Equal(sender.sentBody, []byte{0x0a, 0x0b}) {
		t.Fatalf("sent callback cmd=%s body=%x", sender.sentCmd, sender.sentBody)
	}
	if !sender.closed {
		t.Fatal("exchange sender was not disconnected")
	}
	if fake.nativeCmd != sender.sentCmd || !bytes.Equal(fake.nativeData, []byte{0xca, 0xfe}) || fake.nativeCallback != 42 {
		t.Fatalf("native receive cmd=%s data=%x callback=%d", fake.nativeCmd, fake.nativeData, fake.nativeCallback)
	}
	if !strings.Contains(resp.Body.String(), `"cmd":"wtlogin.login"`) {
		t.Fatalf("non-ECDH callback should be preserved after resign, body=%s", resp.Body.String())
	}
	if strings.Contains(resp.Body.String(), `"cmd":"trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey"`) {
		t.Fatalf("ECDH callback should be consumed after resign, body=%s", resp.Body.String())
	}
	if strings.Contains(resp.Body.String(), `"cmd":"trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Establish"`) {
		t.Fatalf("ECDH callback created during resign should not be returned, body=%s", resp.Body.String())
	}
	if strings.Contains(resp.Body.String(), `"callback_id":100`) || strings.Contains(resp.Body.String(), `"body":"ee"`) {
		t.Fatalf("callbacks created during resign should not be returned, body=%s", resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), `"sign":"aa"`) {
		t.Fatalf("expected resigned result, body=%s", resp.Body.String())
	}
}

func TestEnergyAcceptsFormBody(t *testing.T) {
	fake := &fakeSession{}
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return fake, nil
	})

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/custom_energy", strings.NewReader("uin=10086&androidId=a&guid=g&data=hello&salt=0a0b"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	if fake.energyReq.Data != "hello" || !bytes.Equal(fake.energyReq.Salt, []byte{0x0a, 0x0b}) {
		t.Fatalf("energy request = %+v salt=%x", fake.energyReq, fake.energyReq.Salt)
	}
	if !strings.Contains(resp.Body.String(), `"data":"cafe"`) {
		t.Fatalf("body = %s", resp.Body.String())
	}
}

func TestByteRoutesReturnHexString(t *testing.T) {
	fake := &fakeSession{}
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return fake, nil
	})

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/get_byte?uin=10086&android_id=a&guid=g&data=810_d&salt=0a0b", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), `"data":"bd"`) {
		t.Fatalf("get_byte status=%d body=%s", resp.Code, resp.Body.String())
	}
	if fake.byteReq.UIN != "10086" || fake.byteReq.Data != "810_d" || fake.byteReq.GUID != "g" || !bytes.Equal(fake.byteReq.Salt, []byte{0x0a, 0x0b}) {
		t.Fatalf("byte req = %+v salt=%x", fake.byteReq, fake.byteReq.Salt)
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/get_tlv553?uin=10086&android_id=a&guid=g&data=abc", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), `"data":"0deb09"`) {
		t.Fatalf("get_tlv553 status=%d body=%s", resp.Code, resp.Body.String())
	}
	if fake.xwUIN != "10086" {
		t.Fatalf("xw uin = %s", fake.xwUIN)
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/get_cmd_whitelist?uin=10086&android_id=a&guid=g", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), `"wtlogin.login"`) {
		t.Fatalf("whitelist status=%d body=%s", resp.Code, resp.Body.String())
	}
}

func TestMissingAutoRegisterKeysMapToBadRequest(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return nil, session.ErrMissingKey
	})
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/sign?uin=10086&version=9.1.55&cmd=wtlogin.login&seq=1&buffer=0a", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), "First use must be submitted") {
		t.Fatalf("body = %s", resp.Body.String())
	}
}

func TestUnregisteredSessionMapsToNotFound(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return nil, session.ErrSessionNotFound
	})
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/est?uin=10086", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusNotFound {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
}

func TestInvalidVersionMapsToBadRequest(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return nil, session.ErrInvalidVersion
	})
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/est?uin=10086&version=missing", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), "Invalid version.") {
		t.Fatalf("body = %s", resp.Body.String())
	}
}

func TestMissingParameterUsesKotlinMessage(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/est", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), "Lack of param uin") {
		t.Fatalf("body = %s", resp.Body.String())
	}
}

func TestInvalidHexReturnsBadRequest(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/sign?uin=10086&version=9.1.55&cmd=wtlogin.login&seq=1&buffer=zz", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
}

func TestSignRequiresCmdAndSeq(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/sign?uin=10086&version=9.1.55&seq=1&buffer=0a", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusBadRequest || !strings.Contains(resp.Body.String(), "Lack of param cmd") {
		t.Fatalf("missing cmd status=%d body=%s", resp.Code, resp.Body.String())
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/sign?uin=10086&version=9.1.55&cmd=wtlogin.login&buffer=0a", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusBadRequest || !strings.Contains(resp.Body.String(), "Lack of param seq") {
		t.Fatalf("missing seq status=%d body=%s", resp.Code, resp.Body.String())
	}
}

func TestAPIKeyRejectsBusinessRoutes(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	server.APIKey = "secret"

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/est?uin=10086&key=wrong", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusForbidden {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), "Wrong API key.") {
		t.Fatalf("body = %s", resp.Body.String())
	}
}

func TestAPIKeyAcceptsBearerHeader(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	server.APIKey = "secret"

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/est?uin=10086", nil)
	req.Header.Set("Authorization", "Bearer secret")
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
}

func TestHealthDoesNotRequireAPIKey(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return nil, errors.New("should not fetch")
	})
	server.APIKey = "secret"

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
}

func TestBusinessRoutesOnlyAllowGetOrPost(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/est?uin=10086", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	if resp.Header().Get("Allow") != "GET, POST" {
		t.Fatalf("allow = %q", resp.Header().Get("Allow"))
	}
}

func TestHandlerReportsInternalErrors(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return nil, errors.New("boom")
	})
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/est?uin=10086", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
}
