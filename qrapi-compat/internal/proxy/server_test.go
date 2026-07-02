package proxy

import (
	"crypto/ecdh"
	"crypto/md5"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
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

func TestV2EnergyDoesNotTreatVersionAsSDKVersion(t *testing.T) {
	upstreamHit := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)

	req := httptest.NewRequest(http.MethodGet, "/v2/energyx?uin=10086&guid=00112233445566778899aabbccddeeff&version=6.0.0.2498&sub_cmd=9&mode=v2&data=810_9", nil)
	resp := httptest.NewRecorder()
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	if upstreamHit {
		t.Fatal("upstream should not be called when v2 sdk_version is missing")
	}
	if !strings.Contains(resp.Body.String(), "sdk_version") {
		t.Fatalf("body should mention sdk_version, got %s", resp.Body.String())
	}
}

func TestV2EnergyUsesVersionForQsignVersion(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("version"); got != "8.9.68" {
			t.Fatalf("upstream qsign version = %q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success", "data": "beef"})
	}))
	defer upstream.Close()
	server := newTestServer(t, upstream.URL)

	req := httptest.NewRequest(http.MethodGet, "/v2/energyx?uin=10086&guid=00112233445566778899aabbccddeeff&version=8.9.68&sdk_version=6.0.0.2498&sub_cmd=9&mode=v2&data=810_9", nil)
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

	req := httptest.NewRequest(http.MethodGet, "/v2/energyx?uin=10086&guid=00112233445566778899aabbccddeeff&version=9.1.55&sdk_version=6.0.0.2498&sub_cmd=9&mode=v2&data=810_9", nil)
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
