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

func newTestServer(t *testing.T, upstream string) *Server {
	t.Helper()
	server, err := NewServer(Config{Upstream: upstream, DefaultVersion: "9.1.55", Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return server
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
