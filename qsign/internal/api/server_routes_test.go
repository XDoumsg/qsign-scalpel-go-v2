package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/jni"
	"qsign/internal/qq"
	"qsign/internal/session"
	"qsign/internal/sign"
	"qsign/internal/stats"
	"strings"
	"testing"
	"time"
)

type detectionSession struct {
	fakeSession
	bit string
}

func (s *detectionSession) GlobalValue(name string) (any, bool) {
	if name != "Detection" {
		return nil, false
	}
	return &jni.DetectionResult{BitVal: s.bit}, true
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
	server.Config = &config.Config{
		Server: config.ServerConfig{TrustNginxIP: true},
		Protocols: []config.Protocol{{
			Version: "9.1.16",
			Qua:     "test-qua",
		}},
	}

	body := `{"uin":10086,"android_id":"android-a","guid":"guid-a","version":"9.1.16","cmd":"wtlogin.login","buffer":"0a0b","seq":4096,"signUin":"1911085102"}`
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sign", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "203.0.113.10, 10.0.0.1")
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
	if gotEnv.UIN != 10086 || gotEnv.AndroidID != "android-a" || gotEnv.GUID != "guid-a" || gotEnv.ClientIP != "203.0.113.10" || gotVersion != "9.1.16" {
		t.Fatalf("env=%+v version=%q", gotEnv, gotVersion)
	}
	if fake.signReq.Cmd != "wtlogin.login" || fake.signReq.Seq != 4096 || fake.signReq.UIN != "10086" || !bytes.Equal(fake.signReq.Buffer, []byte{0x0a, 0x0b}) {
		t.Fatalf("sign request = %+v buffer=%x", fake.signReq, fake.signReq.Buffer)
	}
}

func TestSignRecordsDetectionBitInRecentStats(t *testing.T) {
	collector := newTestStatsCollector(t)
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &detectionSession{bit: "101001"}, nil
	})
	server.Stats = collector
	server.Config = &config.Config{Protocols: []config.Protocol{{Version: "9.1.16", Qua: "test-qua"}}}

	body := `{"uin":10086,"android_id":"android-a","guid":"guid-a","version":"9.1.16","cmd":"wtlogin.login","buffer":"0a0b","seq":4096}`
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sign", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}

	recent, err := collector.Recent(context.Background(), stats.Query{Days: 1, Route: "/sign"}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(recent) != 1 || recent[0].Bit != "101001" {
		t.Fatalf("recent stats = %+v", recent)
	}
}

func TestSignIgnoresNginxHeadersByDefault(t *testing.T) {
	fake := &fakeSession{}
	var gotEnv env.Data
	server := New(func(_ context.Context, envData env.Data, _ string) (Session, error) {
		gotEnv = envData
		return fake, nil
	})

	body := `{"uin":10086,"android_id":"android-a","guid":"guid-a","version":"9.1.16","cmd":"wtlogin.login","buffer":"0a0b","seq":4096}`
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sign", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "203.0.113.10")
	req.RemoteAddr = "198.51.100.20:54321"
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	if gotEnv.ClientIP != "198.51.100.20" {
		t.Fatalf("client ip = %q, want remote addr", gotEnv.ClientIP)
	}
}

func TestSignDefaultsVersionFromConfig(t *testing.T) {
	fake := &fakeSession{}
	var gotVersion string
	server := New(func(_ context.Context, _ env.Data, version string) (Session, error) {
		gotVersion = version
		return fake, nil
	})
	server.Config = &config.Config{
		InitVersion: "9.3.15",
		Protocols: []config.Protocol{{
			Version: "9.3.15",
			Qua:     "V1_AND_SQ_9.3.15_14880_YYB_D",
		}},
	}

	req := httptest.NewRequest(http.MethodGet, "/sign?uin=10086&androidId=01&guid=01&cmd=wtlogin.login&seq=1&buffer=0a", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	if gotVersion != "9.3.15" {
		t.Fatalf("fetch version = %q", gotVersion)
	}
	if fake.signReq.Qua != "V1_AND_SQ_9.3.15_14880_YYB_D" {
		t.Fatalf("qua = %q", fake.signReq.Qua)
	}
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
	server.APIKey = "secret"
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
	if resp.Code != http.StatusForbidden {
		t.Fatalf("missing key status = %d body=%s", resp.Code, resp.Body.String())
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/?key=secret", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	var out response
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	data := out.Data.(map[string]any)
	if data["version"] != "qsign-server" || data["counter"].(float64) != 0 {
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
			Prestart: []session.PrestartStatus{{
				Version:  "9.3.15",
				Target:   1,
				Ready:    1,
				Creating: 0,
				Failed:   0,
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
	prestart := sessionData["prestart"].([]any)
	firstPrestart := prestart[0].(map[string]any)
	if firstPrestart["version"] != "9.3.15" || firstPrestart["ready"].(float64) != 1 {
		t.Fatalf("prestart = %+v", firstPrestart)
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
	if first["min_ms"].(float64) < 0 || first["max_ms"].(float64) < first["min_ms"].(float64) {
		t.Fatalf("stats min/max row = %+v", first)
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

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/stats/recent?key=secret&route=/sign&limit=10", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("recent stats status=%d body=%s", resp.Code, resp.Body.String())
	}
	out = response{}
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	recentRows := out.Data.([]any)
	if len(recentRows) != 1 {
		t.Fatalf("recent rows = %+v", recentRows)
	}
	recent := recentRows[0].(map[string]any)
	if recent["route"] != "/sign" || recent["uin"].(float64) != 10086 || recent["version"] != "9.1.55" {
		t.Fatalf("recent row = %+v", recent)
	}

	for _, values := range []map[string]string{
		{"UIN": "20001"},
		{"user_id": "20002"},
		{"userId": "20003"},
		{"userID": "20004"},
		{"account": "20005"},
		{"qq": "20006"},
	} {
		if got, ok := uinValue(values); !ok || got == 0 {
			t.Fatalf("uinValue(%+v) = %d, %v", values, got, ok)
		}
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
	collector.Record(stats.Record{Route: "/sign", Bit: "101001", Method: "POST", Status: 200, Code: 0, ElapsedMS: 12, UIN: 10086, Version: "9.1.55", HasUser: true})
	collector.Record(stats.Record{Route: "/energy", Method: "GET", Status: 200, Code: 0, ElapsedMS: 8, UIN: 20001, Version: "9.1.55"})

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/stats.html?key=secret&version=9.1.55&period=24h", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	if !strings.Contains(resp.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("content-type=%q", resp.Header().Get("Content-Type"))
	}
	body := resp.Body.String()
	for _, want := range []string{"QSign 统计", "/sign", "10086", "9.1.55", "位检测", "101001", "请求趋势", "24h", "物理内存", "CPU 负载", "1分钟负载", "SQLite", "20001"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in body=%s", want, body)
		}
	}
	if strings.Contains(body, `action="/stats.html"`) {
		t.Fatalf("stats form should not use an absolute action path")
	}
	for _, want := range []string{"fetch(url.toString()", "_partial\", \"main", "canRefreshStats", "selectionchange", "copy"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing refresh guard %q in body=%s", want, body)
		}
	}
	if strings.Contains(body, "window.location.reload") {
		t.Fatalf("stats page should not refresh the whole page")
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/stats.html?key=secret&_partial=main", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("partial status=%d body=%s", resp.Code, resp.Body.String())
	}
	partialBody := strings.TrimSpace(resp.Body.String())
	if !strings.HasPrefix(partialBody, "<main>") || strings.Contains(partialBody, "<html") || strings.Contains(partialBody, "<script") {
		t.Fatalf("partial should return only main html, body=%s", partialBody)
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/stats?key=secret&route=/stats.html", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("stats query status=%d body=%s", resp.Code, resp.Body.String())
	}
	var statsOut response
	if err := json.Unmarshal(resp.Body.Bytes(), &statsOut); err != nil {
		t.Fatal(err)
	}
	if rows := statsOut.Data.([]any); len(rows) != 0 {
		t.Fatalf("stats.html should not be tracked, rows=%+v", rows)
	}
}

func TestStatsHTMLPartialIncludesSessionStatusWithoutStatsCollector(t *testing.T) {
	controller := &fakeSessionController{
		status: session.Status{
			Total:           1,
			MaxSessionCount: 30,
			Prestart: []session.PrestartStatus{{
				Version:         "9.3.15",
				Target:          1,
				Ready:           1,
				Creating:        0,
				LastSuccessUnix: 946684800,
			}},
		},
	}
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	server.APIKey = "secret"
	server.Sessions = controller

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/stats.html?key=secret&_partial=main", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	body := resp.Body.String()
	for _, want := range []string{"预启动状态", "9.3.15", "待命数", "1 / 30", time.Unix(946684800, 0).Format("2006-01-02 15:04:05")} {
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
