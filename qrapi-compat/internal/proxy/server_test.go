package proxy

import (
	"crypto/ecdh"
	"crypto/md5"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"qrapi-compat/internal/compat"
	qcrypto "qrapi-compat/internal/crypto"
)

func TestPlainSignxConvertsUpstreamResponse(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sign" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		if r.URL.Query().Get("cmd") != "wtlogin.login" {
			t.Fatalf("query = %s", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"msg":  "success",
			"data": map[string]string{"sign": "01", "extra": "02", "token": "03"},
		})
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)

	req := httptest.NewRequest(http.MethodGet, "/signx?uin=10086&version=9.1.55&cmd=wtlogin.login&seq=1&buffer=0a", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	var decoded compat.LegacyResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Code != compat.CodeSuccess || decoded.Message != "操作成功" {
		t.Fatalf("response = %+v", decoded)
	}
	data := decoded.Data.(map[string]any)
	if data["sign"] != "01" || data["extra"] != "02" || data["token"] != "03" {
		t.Fatalf("data = %+v", data)
	}
}

func TestPlainSignxSanitizesForwardedIPByDefault(t *testing.T) {
	var gotForwardedFor string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotForwardedFor = r.Header.Get("X-Forwarded-For")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"msg":  "success",
			"data": map[string]string{"sign": "01", "extra": "02", "token": "03"},
		})
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)

	req := httptest.NewRequest(http.MethodGet, "/signx?uin=10086&version=9.1.55&cmd=wtlogin.login&seq=1&buffer=0a", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.10")
	req.RemoteAddr = "198.51.100.20:54321"
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	if gotForwardedFor != "198.51.100.20" {
		t.Fatalf("X-Forwarded-For = %q, want sanitized remote addr", gotForwardedFor)
	}
}

func TestPlainSignxTrustsNginxIPWhenEnabled(t *testing.T) {
	var gotForwardedFor string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotForwardedFor = r.Header.Get("X-Forwarded-For")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"msg":  "success",
			"data": map[string]string{"sign": "01", "extra": "02", "token": "03"},
		})
	}))
	defer upstream.Close()
	server, err := NewServer(Config{Upstream: upstream.URL, DefaultVersion: "9.1.55", Timeout: time.Second, TrustNginxIP: true})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/signx?uin=10086&version=9.1.55&cmd=wtlogin.login&seq=1&buffer=0a", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.10, 10.0.0.1")
	req.RemoteAddr = "198.51.100.20:54321"
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	if gotForwardedFor != "203.0.113.10" {
		t.Fatalf("X-Forwarded-For = %q, want nginx header client IP", gotForwardedFor)
	}
}

func TestV2PlainSignxPreservesServerSignFields(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"msg":  "success",
			"data": map[string]any{
				"sign":  "01",
				"extra": "02",
				"token": "03",
				"o3did": "token-text",
				"requestCallback": []map[string]any{{
					"cmd":         "trpc.o3.report.Report.SsoReport",
					"body":        "aabb",
					"callback_id": float64(1234),
				}},
				"bit":     "bit-value",
				"version": "9.3.15",
				"timing": map[string]any{
					"callback_count": float64(1),
				},
			},
		})
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)

	req := httptest.NewRequest(http.MethodGet, "/v2/signx?uin=10086&version=9.3.15&cmd=wtlogin.login&seq=1&buffer=0a", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	var decoded serverResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Code != 0 || decoded.Msg != "success" {
		t.Fatalf("response = %+v", decoded)
	}
	data := decoded.Data.(map[string]any)
	if data["sign"] != "01" || data["extra"] != "02" || data["token"] != "03" {
		t.Fatalf("base data = %+v", data)
	}
	if data["o3did"] != "token-text" || data["bit"] != "bit-value" || data["version"] != "9.3.15" {
		t.Fatalf("server fields = %+v", data)
	}
	callbacks, ok := data["requestCallback"].([]any)
	if !ok || len(callbacks) != 1 {
		t.Fatalf("requestCallback = %#v", data["requestCallback"])
	}
	callback := callbacks[0].(map[string]any)
	if callback["cmd"] != "trpc.o3.report.Report.SsoReport" || callback["body"] != "aabb" || callback["callback_id"] != float64(1234) {
		t.Fatalf("callback = %+v", callback)
	}
	timing := data["timing"].(map[string]any)
	if timing["callback_count"] != float64(1) {
		t.Fatalf("timing = %+v", timing)
	}
}

func TestV1PlainSignxKeepsLegacySignFields(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"msg":  "success",
			"data": map[string]any{
				"sign":            "01",
				"extra":           "02",
				"token":           "03",
				"requestCallback": []map[string]any{{"cmd": "cmd", "body": "aa", "callback_id": 7}},
				"bit":             "bit-value",
				"version":         "9.3.15",
				"timing":          map[string]any{"callback_count": 1},
			},
		})
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)

	req := httptest.NewRequest(http.MethodGet, "/signx?uin=10086&version=9.3.15&cmd=wtlogin.login&seq=1&buffer=0a", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	var decoded compat.LegacyResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	data := decoded.Data.(map[string]any)
	for _, key := range []string{"requestCallback", "bit", "version", "timing"} {
		if _, ok := data[key]; ok {
			t.Fatalf("legacy response should omit %s: %+v", key, data)
		}
	}
}

func TestEncryptedSignRoundTrip(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"msg":  "success",
			"data": map[string]string{"sign": "aa", "extra": "bb", "token": "cc"},
		})
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)
	body, clientCodec := encryptedRequest(t, `{"uin":10086,"version":"9.1.55","cmd":"wtlogin.login","seq":1,"buffer":"0a"}`)

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sign", strings.NewReader(string(body)))
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%x", resp.Code, resp.Body.Bytes())
	}
	plain := decryptResponse(t, clientCodec, resp.Body.Bytes())
	var decoded compat.LegacyResponse
	if err := json.Unmarshal(plain, &decoded); err != nil {
		t.Fatalf("plain=%s err=%v", plain, err)
	}
	if decoded.Code != compat.CodeSuccess {
		t.Fatalf("decoded = %+v", decoded)
	}
}

func TestEncryptedSignNonWhitelistReturnsEmptyWithoutUpstream(t *testing.T) {
	upstreamHit := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)
	body, clientCodec := encryptedRequest(t, `{"uin":10086,"version":"9.1.55","cmd":"unknown.cmd","seq":1,"buffer":"0a"}`)

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sign", strings.NewReader(string(body)))
	server.Handler().ServeHTTP(resp, req)
	if upstreamHit {
		t.Fatal("upstream should not be called for non-whitelisted encrypted /sign")
	}
	plain := decryptResponse(t, clientCodec, resp.Body.Bytes())
	if !strings.Contains(string(plain), `"sign":""`) {
		t.Fatalf("plain = %s", plain)
	}
}

func TestCustomEnergyConvertsHexData(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/custom_energy" || r.URL.Query().Get("salt") != "0a0b" {
			t.Fatalf("request = %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": "cafe"})
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)

	req := httptest.NewRequest(http.MethodPost, "/custom_energy", strings.NewReader("uin=10086&data=hello&salt=0a0b"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)

	var decoded compat.LegacyResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Data != "cafe" {
		t.Fatalf("response = %+v", decoded)
	}
}

func TestCustomEnergyTreatsVersionAsSDKVersionCompatibilityAlias(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if got := query.Get("version"); got != "9.1.55" {
			t.Fatalf("upstream qsign version = %q, want default qsign version", got)
		}
		if got := query.Get("salt"); got != "0a0b" {
			t.Fatalf("salt = %s", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": "cafe"})
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)

	req := httptest.NewRequest(http.MethodGet, "/custom_energy?uin=10086&version=6.0.0.2498&data=810_9&salt=0a0b", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
}

func TestCustomEnergySupportsExplicitQsignVersion(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("version"); got != "9.3.15" {
			t.Fatalf("upstream qsign version = %q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": "cafe"})
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)

	req := httptest.NewRequest(http.MethodGet, "/custom_energy?uin=10086&version=6.0.0.2498&qsign_version=9.3.15&data=810_9&salt=0a0b", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
}

func TestV2PlainCustomEnergyxReturnsServerResponse(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("version"); got != "9.3.15" {
			t.Fatalf("upstream qsign version = %q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": "cafe"})
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)

	req := httptest.NewRequest(http.MethodGet, "/v2/custom_energyx?uin=10086&version=6.0.0.2498&qsign_version=9.3.15&data=810_9&salt=0a0b", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	var decoded serverResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Code != 0 || decoded.Msg != "success" || decoded.Data != "cafe" {
		t.Fatalf("response = %+v", decoded)
	}
}

func TestV2EncryptedCustomEnergyRoundTrip(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("version"); got != "9.3.15" {
			t.Fatalf("upstream qsign version = %q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": "cafe"})
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)
	body, clientCodec := encryptedRequest(t, `{"uin":10086,"version":"6.0.0.2498","qsign_version":"9.3.15","data":"810_9","salt":"0a0b"}`)

	req := httptest.NewRequest(http.MethodPost, "/v2/custom_energy", strings.NewReader(string(body)))
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%x", resp.Code, resp.Body.Bytes())
	}
	plain := decryptResponse(t, clientCodec, resp.Body.Bytes())
	var decoded compat.LegacyResponse
	if err := json.Unmarshal(plain, &decoded); err != nil {
		t.Fatalf("plain=%s err=%v", plain, err)
	}
	if decoded.Code != compat.CodeSuccess || decoded.Data != "cafe" {
		t.Fatalf("response = %+v", decoded)
	}
}

func TestV2PlainServerAPICatchAllPassesThroughServerRoutesWithXSuffix(t *testing.T) {
	var gotPath, gotQuery string
	upstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": "est"})
	})
	server, err := NewServer(Config{
		Upstream:        "http://127.0.0.1:8088",
		UpstreamHandler: upstreamHandler,
		DefaultVersion:  "9.1.55",
		Timeout:         time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/v2/estx?uin=10086&version=9.3.15", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	if gotPath != "/est" || gotQuery != "uin=10086&version=9.3.15" {
		t.Fatalf("embedded handler got %s?%s", gotPath, gotQuery)
	}
	var decoded serverResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Code != 0 || decoded.Msg != "success" || decoded.Data != "est" {
		t.Fatalf("response = %+v", decoded)
	}
}

func TestV2EncryptedServerAPICatchAllPassesThroughServerRoutes(t *testing.T) {
	var gotPath, gotBody string
	upstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": "est"})
	})
	server, err := NewServer(Config{
		Upstream:        "http://127.0.0.1:8088",
		UpstreamHandler: upstreamHandler,
		DefaultVersion:  "9.1.55",
		Timeout:         time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	body, clientCodec := encryptedRequest(t, `{"uin":10086,"version":"9.3.15"}`)

	req := httptest.NewRequest(http.MethodPost, "/v2/est", strings.NewReader(string(body)))
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%x", resp.Code, resp.Body.Bytes())
	}
	if gotPath != "/est" || gotBody != `{"uin":10086,"version":"9.3.15"}` {
		t.Fatalf("embedded handler got path=%s body=%s", gotPath, gotBody)
	}
	plain := decryptResponse(t, clientCodec, resp.Body.Bytes())
	var decoded serverResponse
	if err := json.Unmarshal(plain, &decoded); err != nil {
		t.Fatalf("plain=%s err=%v", plain, err)
	}
	if decoded.Code != 0 || decoded.Msg != "success" || decoded.Data != "est" {
		t.Fatalf("response = %+v", decoded)
	}
}

func TestV2EncryptedServerAPICatchAllDoesNotRequireAPIKey(t *testing.T) {
	var gotPath string
	var gotPayload map[string]any
	upstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &gotPayload); err != nil {
			t.Fatalf("upstream body=%s err=%v", body, err)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": []string{"wtlogin.login"}})
	})
	server, err := NewServer(Config{
		Upstream:        "http://127.0.0.1:8088",
		UpstreamHandler: upstreamHandler,
		APIKey:          "secret",
		DefaultVersion:  "9.1.55",
		Timeout:         time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	body, clientCodec := encryptedRequest(t, `{"uin":10086,"android_id":"xxx","guid":"xxx"}`)

	req := httptest.NewRequest(http.MethodPost, "/v2/get_cmd_whitelist", strings.NewReader(string(body)))
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%x", resp.Code, resp.Body.Bytes())
	}
	if gotPath != "/get_cmd_whitelist" {
		t.Fatalf("embedded handler got path=%s", gotPath)
	}
	if gotPayload["key"] != "secret" || gotPayload["android_id"] != "xxx" || gotPayload["guid"] != "xxx" || gotPayload["uin"] != float64(10086) {
		t.Fatalf("embedded handler got payload=%+v", gotPayload)
	}
	plain := decryptResponse(t, clientCodec, resp.Body.Bytes())
	var decoded serverResponse
	if err := json.Unmarshal(plain, &decoded); err != nil {
		t.Fatalf("plain=%s err=%v", plain, err)
	}
	if decoded.Code != 0 || decoded.Msg != "success" {
		t.Fatalf("response = %+v", decoded)
	}
}

func TestV2EncryptedServerAPICatchAllOverridesClientAPIKey(t *testing.T) {
	var gotPayload map[string]any
	upstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &gotPayload); err != nil {
			t.Fatalf("upstream body=%s err=%v", body, err)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success"})
	})
	server, err := NewServer(Config{
		Upstream:        "http://127.0.0.1:8088",
		UpstreamHandler: upstreamHandler,
		APIKey:          "secret",
		DefaultVersion:  "9.1.55",
		Timeout:         time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := encryptedRequest(t, `{"key":"wrong","uin":10086,"android_id":"xxx","guid":"xxx"}`)

	req := httptest.NewRequest(http.MethodPost, "/v2/get_cmd_whitelist", strings.NewReader(string(body)))
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%x", resp.Code, resp.Body.Bytes())
	}
	if gotPayload["key"] != "secret" {
		t.Fatalf("embedded handler got payload=%+v", gotPayload)
	}
}

func TestV2PlainServerAPIWithXSuffixRequiresAPIKey(t *testing.T) {
	var gotPaths []string
	upstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPaths = append(gotPaths, r.URL.Path)
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": "ok"})
	})
	server, err := NewServer(Config{
		Upstream:        "http://127.0.0.1:8088",
		UpstreamHandler: upstreamHandler,
		APIKey:          "secret",
		DefaultVersion:  "9.1.55",
		Timeout:         time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/v2/get_cmd_whitelistx?uin=10086&android_id=xxx&guid=xxx", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusForbidden {
		t.Fatalf("missing key status=%d body=%s", resp.Code, resp.Body.String())
	}
	if len(gotPaths) != 0 {
		t.Fatalf("embedded handler should not be called without key: %v", gotPaths)
	}

	req = httptest.NewRequest(http.MethodGet, "/v2/get_cmd_whitelistx?key=secret&uin=10086&android_id=xxx&guid=xxx", nil)
	resp = httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("with key status=%d body=%s", resp.Code, resp.Body.String())
	}
	if len(gotPaths) != 1 || gotPaths[0] != "/get_cmd_whitelist" {
		t.Fatalf("embedded handler got paths=%v", gotPaths)
	}
}

func TestV2CatchAllRejectsPlainRequestWithoutXSuffix(t *testing.T) {
	upstreamHit := false
	upstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
	})
	server, err := NewServer(Config{
		Upstream:        "http://127.0.0.1:8088",
		UpstreamHandler: upstreamHandler,
		DefaultVersion:  "9.1.55",
		Timeout:         time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/v2/get_cmd_whitelist?uin=10086&android_id=xxx&guid=xxx", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	if upstreamHit {
		t.Fatal("upstream should not be called for plain /v2/get_cmd_whitelist")
	}
}

func TestV2ServerAPIRootPassesThroughIndex(t *testing.T) {
	var gotPath string
	upstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": map[string]any{"version": "qsign-server"}})
	})
	server, err := NewServer(Config{
		Upstream:        "http://127.0.0.1:8088",
		UpstreamHandler: upstreamHandler,
		DefaultVersion:  "9.1.55",
		Timeout:         time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/v2", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	if gotPath != "/" {
		t.Fatalf("embedded handler got %s", gotPath)
	}
}

func TestV2HealthxUsesServerResponseShape(t *testing.T) {
	server := newTestServer(t, "http://127.0.0.1:8088")

	req := httptest.NewRequest(http.MethodGet, "/v2/healthx", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	var decoded serverResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Code != 0 || decoded.Msg != "ok" || decoded.Data != nil {
		t.Fatalf("response = %+v", decoded)
	}
}

func TestV2EncryptedHealthRoundTrip(t *testing.T) {
	server := newTestServer(t, "http://127.0.0.1:8088")
	body, clientCodec := encryptedRequest(t, `{}`)

	req := httptest.NewRequest(http.MethodPost, "/v2/health", strings.NewReader(string(body)))
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%x", resp.Code, resp.Body.Bytes())
	}
	plain := decryptResponse(t, clientCodec, resp.Body.Bytes())
	var decoded serverResponse
	if err := json.Unmarshal(plain, &decoded); err != nil {
		t.Fatalf("plain=%s err=%v", plain, err)
	}
	if decoded.Code != 0 || decoded.Msg != "ok" || decoded.Data != nil {
		t.Fatalf("response = %+v", decoded)
	}
}

func TestQSignPrefixPassesThroughEmbeddedHandler(t *testing.T) {
	var gotPath, gotQuery string
	upstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		w.Header().Set("X-QSign-Web", "embedded")
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": "ok"})
	})
	server, err := NewServer(Config{
		Upstream:        "http://127.0.0.1:8088",
		UpstreamHandler: upstreamHandler,
		DefaultVersion:  "9.1.55",
		Timeout:         time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/qsign/sign?uin=10086&cmd=wtlogin.login", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	if gotPath != "/sign" || gotQuery != "uin=10086&cmd=wtlogin.login" {
		t.Fatalf("embedded handler got %s?%s", gotPath, gotQuery)
	}
	if resp.Header().Get("X-QSign-Web") != "embedded" {
		t.Fatalf("missing passthrough header: %v", resp.Header())
	}
}

func TestQSignPrefixRequiresAPIKeyWhenConfigured(t *testing.T) {
	called := false
	upstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.URL.Path != "/" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": "secret"})
	})
	server, err := NewServer(Config{
		Upstream:        "http://127.0.0.1:8088",
		UpstreamHandler: upstreamHandler,
		APIKey:          "secret",
		DefaultVersion:  "9.1.55",
		Timeout:         time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/qsign/", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusForbidden {
		t.Fatalf("missing key status=%d body=%s", resp.Code, resp.Body.String())
	}
	if called {
		t.Fatal("upstream handler was called without key")
	}

	req = httptest.NewRequest(http.MethodGet, "/qsign/?key=secret", nil)
	resp = httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("with key status=%d body=%s", resp.Code, resp.Body.String())
	}
	if !called {
		t.Fatal("upstream handler was not called with key")
	}
}

func TestQSignPrefixProxiesExternalUpstream(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/energy" || r.URL.Query().Get("data") != "810_9" {
			t.Fatalf("request = %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		if r.Header.Get("X-Test-Header") != "keep" {
			t.Fatalf("header not proxied: %v", r.Header)
		}
		w.Header().Set("X-QSign-Web", "external")
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": "beef"})
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)

	req := httptest.NewRequest(http.MethodPost, "/qsign/energy?data=810_9", strings.NewReader("body"))
	req.Header.Set("X-Test-Header", "keep")
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	if resp.Header().Get("X-QSign-Web") != "external" {
		t.Fatalf("missing upstream header: %v", resp.Header())
	}
}

func TestCompatRoutesRecordStats(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"msg":  "success",
			"data": map[string]string{"sign": "01", "extra": "02", "token": "03"},
		})
	}))
	defer upstream.Close()
	recorder := &testStatsRecorder{}
	server, err := NewServer(Config{
		Upstream:       upstream.URL,
		DefaultVersion: "9.1.55",
		Timeout:        time.Second,
		StatsRecorder:  recorder,
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/signx?uin=10086&version=9.1.55&cmd=wtlogin.login&seq=1&buffer=0a", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}

	if len(recorder.records) != 1 {
		t.Fatalf("records = %+v", recorder.records)
	}
	record := recorder.records[0]
	if record.route != "/signx" || record.method != http.MethodGet || record.status != http.StatusOK || record.code != compat.CodeSuccess {
		t.Fatalf("record = %+v", record)
	}
	if record.values["uin"] != "10086" || record.values["version"] != "9.1.55" {
		t.Fatalf("values = %+v", record.values)
	}

	req = httptest.NewRequest(http.MethodGet, "/qsign/stats.html?key=secret", nil)
	resp = httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if len(recorder.records) != 1 {
		t.Fatalf("/qsign stats page should not be recorded by compat layer: %+v", recorder.records)
	}
}

func TestEmbeddedQSignDisablesCompatStats(t *testing.T) {
	recorder := &testStatsRecorder{}
	upstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"msg":  "success",
			"data": map[string]string{"sign": "01", "extra": "02", "token": "03"},
		})
	})
	server, err := NewServer(Config{
		Upstream:        "http://127.0.0.1:8088",
		UpstreamHandler: upstreamHandler,
		DefaultVersion:  "9.1.55",
		Timeout:         time.Second,
		StatsRecorder:   recorder,
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/signx?uin=10086&version=9.1.55&cmd=wtlogin.login&seq=1&buffer=0a", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	if len(recorder.records) != 0 {
		t.Fatalf("embedded qsign should own stats, compat records = %+v", recorder.records)
	}
}

func TestEncryptedCompatSignRecordsDecodedStatsValues(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if got := query.Get("uin"); got != "10086" {
			t.Fatalf("upstream uin = %q", got)
		}
		if got := query.Get("version"); got != "9.1.55" {
			t.Fatalf("upstream version = %q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"msg":  "success",
			"data": map[string]string{"sign": "01", "extra": "02", "token": "03"},
		})
	}))
	defer upstream.Close()
	recorder := &testStatsRecorder{}
	server, err := NewServer(Config{
		Upstream:       upstream.URL,
		DefaultVersion: "9.1.55",
		Timeout:        time.Second,
		StatsRecorder:  recorder,
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := encryptedRequest(t, `{"uin":10086,"cmd":"wtlogin.login","seq":1,"buffer":"0a"}`)

	req := httptest.NewRequest(http.MethodPost, "/sign", strings.NewReader(string(body)))
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%x", resp.Code, resp.Body.Bytes())
	}

	if len(recorder.records) != 1 {
		t.Fatalf("records = %+v", recorder.records)
	}
	record := recorder.records[0]
	if record.route != "/sign" || record.method != http.MethodPost || record.status != http.StatusOK || record.code != compat.CodeSuccess {
		t.Fatalf("record = %+v", record)
	}
	if record.values["uin"] != "10086" || record.values["version"] != "9.1.55" {
		t.Fatalf("values = %+v", record.values)
	}
}

func TestEncryptedCompatSignNonWhitelistRecordsDefaultVersion(t *testing.T) {
	upstreamHit := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
	}))
	defer upstream.Close()
	recorder := &testStatsRecorder{}
	server, err := NewServer(Config{
		Upstream:       upstream.URL,
		DefaultVersion: "9.1.55",
		Timeout:        time.Second,
		StatsRecorder:  recorder,
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := encryptedRequest(t, `{"uin":10086,"cmd":"unknown.cmd","seq":1,"buffer":"0a"}`)

	req := httptest.NewRequest(http.MethodPost, "/sign", strings.NewReader(string(body)))
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if upstreamHit {
		t.Fatal("upstream should not be called for non-whitelisted encrypted /sign")
	}
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%x", resp.Code, resp.Body.Bytes())
	}

	if len(recorder.records) != 1 {
		t.Fatalf("records = %+v", recorder.records)
	}
	record := recorder.records[0]
	if record.route != "/sign" || record.method != http.MethodPost || record.status != http.StatusOK || record.code != compat.CodeSuccess {
		t.Fatalf("record = %+v", record)
	}
	if record.values["uin"] != "10086" || record.values["cmd"] != "unknown.cmd" || record.values["version"] != "9.1.55" {
		t.Fatalf("values = %+v", record.values)
	}
}

func TestEnergyTreatsVersionAsSDKVersionCompatibilityAlias(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if got := query.Get("version"); got != "9.1.55" {
			t.Fatalf("upstream qsign version = %q, want default qsign version", got)
		}
		wantSaltPrefix := "00000000001000112233445566778899aabbccddeeff000a362e302e302e32343938"
		if got := query.Get("salt"); !strings.HasPrefix(got, wantSaltPrefix) {
			t.Fatalf("salt = %s, want prefix %s", got, wantSaltPrefix)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": "beef"})
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)

	req := httptest.NewRequest(http.MethodGet, "/energyx?uin=10086&guid=00112233445566778899aabbccddeeff&version=6.0.0.2498&subCmd=9&mode=v2&data=810_9", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
}

func TestEnergySupportsExplicitSDKAndQsignVersions(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if got := query.Get("version"); got != "8.9.68" {
			t.Fatalf("upstream qsign version = %q", got)
		}
		if got := query.Get("salt"); !strings.Contains(got, "362e302e302e32343938") {
			t.Fatalf("salt should contain sdk_version bytes, got %s", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": "beef"})
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)

	req := httptest.NewRequest(http.MethodGet, "/energyx?uin=10086&guid=00112233445566778899aabbccddeeff&sdk_version=6.0.0.2498&qsign_version=8.9.68&subCmd=9&mode=v2&data=810_9", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
}

func TestV2EnergyTreatsVersionAsSDKVersionCompatibilityAlias(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if got := query.Get("version"); got != "9.1.55" {
			t.Fatalf("upstream qsign version = %q, want default qsign version", got)
		}
		if got := query.Get("salt"); !strings.Contains(got, "362e302e302e32343938") {
			t.Fatalf("salt should contain QRAPI version/sdkVersion bytes, got %s", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": "beef"})
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)

	req := httptest.NewRequest(http.MethodGet, "/v2/energyx?uin=10086&guid=00112233445566778899aabbccddeeff&version=6.0.0.2498&sub_cmd=9&mode=v2&data=810_9", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
}

func TestV2EnergyUsesQsignVersionForProtocolVersion(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("version"); got != "8.9.68" {
			t.Fatalf("upstream qsign version = %q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": "beef"})
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)

	req := httptest.NewRequest(http.MethodGet, "/v2/energyx?uin=10086&guid=00112233445566778899aabbccddeeff&version=6.0.0.2498&qsign_version=8.9.68&sub_cmd=9&mode=v2&data=810_9", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
}

func TestPortDefaultVersionAppliesWhenRequestOmitsVersion(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("version"); got != "8.9.68" {
			t.Fatalf("upstream qsign version = %q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"msg":  "success",
			"data": map[string]string{"sign": "01", "extra": "02", "token": "03"},
		})
	}))
	defer upstream.Close()
	server, err := NewServer(Config{
		Upstream:            upstream.URL,
		DefaultVersion:      "9.1.55",
		PortDefaultVersions: map[string]string{"8091": "8.9.68"},
		Timeout:             time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/signx?uin=10086&cmd=wtlogin.login&seq=1&buffer=0a", nil)
	req.Host = "127.0.0.1:8091"
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
}

func TestV2ExplicitVersionOverridesPortDefaultVersion(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("version"); got != "9.1.55" {
			t.Fatalf("upstream qsign version = %q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": "beef"})
	}))
	defer upstream.Close()
	server, err := NewServer(Config{
		Upstream:            upstream.URL,
		DefaultVersion:      "8.9.68",
		PortDefaultVersions: map[string]string{"8091": "9.0.81"},
		Timeout:             time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/v2/energyx?uin=10086&guid=00112233445566778899aabbccddeeff&version=6.0.0.2498&qsign_version=9.1.55&sub_cmd=9&mode=v2&data=810_9", nil)
	req.Host = "127.0.0.1:8091"
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
}

func newTestServer(t *testing.T, upstream string) *Server {
	t.Helper()
	server, err := NewServer(Config{Upstream: upstream, DefaultVersion: "9.1.55", Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return server
}

type testStatsRecorder struct {
	records []testStatsRecord
}

type testStatsRecord struct {
	route    string
	method   string
	status   int
	code     int
	elapsed  time.Duration
	values   map[string]string
	occurred time.Time
}

func (r *testStatsRecorder) RecordQrapiRequest(route, method string, status, code int, elapsed time.Duration, values map[string]string, occurredAt time.Time) {
	copied := map[string]string{}
	for key, value := range values {
		copied[key] = value
	}
	r.records = append(r.records, testStatsRecord{
		route:    route,
		method:   method,
		status:   status,
		code:     code,
		elapsed:  elapsed,
		values:   copied,
		occurred: occurredAt,
	})
}

type clientEnvelopeCodec struct {
	publicKeyDER []byte
	key          []byte
}

func encryptedRequest(t *testing.T, plain string) ([]byte, clientEnvelopeCodec) {
	t.Helper()
	privateKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(privateKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	deriver, err := qcrypto.NewECDHSharedKeyDeriver()
	if err != nil {
		t.Fatal(err)
	}
	key, err := deriver.DeriveMD5Key(publicDER)
	if err != nil {
		t.Fatal(err)
	}
	cipher := qcrypto.NewQQTeaCipher(key).Encrypt([]byte(plain))
	return qcrypto.EncodeEnvelope(&qcrypto.EncryptedEnvelope{PublicKey: publicDER, Cipher: cipher}), clientEnvelopeCodec{publicKeyDER: publicDER, key: key}
}

func decryptResponse(t *testing.T, codec clientEnvelopeCodec, body []byte) []byte {
	t.Helper()
	envelope, err := qcrypto.DecodeEnvelope(body)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := qcrypto.NewQQTeaCipher(codec.key).Decrypt(envelope.Cipher)
	if err != nil {
		t.Fatal(err)
	}
	return plain
}

func TestClientCodecUsesMD5Key(t *testing.T) {
	_, codec := encryptedRequest(t, "{}")
	if len(codec.key) != md5.Size {
		t.Fatalf("key length = %d", len(codec.key))
	}
}
