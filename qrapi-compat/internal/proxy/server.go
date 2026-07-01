package proxy

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"qrapi-compat/internal/compat"
	qcrypto "qrapi-compat/internal/crypto"
)

type Config struct {
	Upstream        string
	UpstreamHandler http.Handler
	APIKey          string
	DefaultVersion  string
	Timeout         time.Duration
	Client          *http.Client
}

type Server struct {
	upstream        *url.URL
	upstreamHandler http.Handler
	apiKey          string
	defaultVersion  string
	client          *http.Client
	codec           *qcrypto.EnvelopeCodec
}

type upstreamResponse struct {
	Code int             `json:"code"`
	Msg  string          `json:"msg"`
	Data json.RawMessage `json:"data"`
}

type upstreamSignData struct {
	Sign  string `json:"sign"`
	Extra string `json:"extra"`
	Token string `json:"token"`
	Bit   string `json:"bit"`
}

type signData struct {
	Extra string `json:"extra"`
	Sign  string `json:"sign"`
	Token string `json:"token"`
}

type apiVersion int

const (
	apiV1 apiVersion = 1
	apiV2 apiVersion = 2
)

func NewServer(cfg Config) (*Server, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 70 * time.Second
	}
	rawUpstream := strings.TrimRight(cfg.Upstream, "/")
	if rawUpstream == "" {
		rawUpstream = "http://127.0.0.1:8088"
	}
	upstream, err := url.Parse(rawUpstream)
	if err != nil {
		return nil, err
	}
	codec, err := qcrypto.NewEnvelopeCodec()
	if err != nil {
		return nil, err
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout}
	}
	defaultVersion := strings.TrimSpace(cfg.DefaultVersion)
	if defaultVersion == "" {
		defaultVersion = "9.1.55"
	}
	return &Server{upstream: upstream, upstreamHandler: cfg.UpstreamHandler, apiKey: cfg.APIKey, defaultVersion: defaultVersion, client: client, codec: codec}, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			writeLegacyJSON(w, http.StatusNotFound, compat.Failure(compat.CodeBadRequest, "not found"))
			return
		}
		writeLegacyJSON(w, http.StatusOK, compat.Success(map[string]string{
			"version": "qrapi-compat",
			"status":  "ok",
		}))
	})
	s.registerVersionedRoutes(mux, "", apiV1)
	s.registerVersionedRoutes(mux, "/v1", apiV1)
	s.registerVersionedRoutes(mux, "/v2", apiV2)
	return mux
}

func (s *Server) registerVersionedRoutes(mux *http.ServeMux, prefix string, version apiVersion) {
	mux.HandleFunc(prefix+"/sign", s.handleEncryptedSign(version))
	mux.HandleFunc(prefix+"/signx", s.handlePlainSign(version))
	mux.HandleFunc(prefix+"/energy", s.handleEncryptedEnergy(version))
	mux.HandleFunc(prefix+"/energyx", s.handlePlainEnergy(version))
	mux.HandleFunc(prefix+"/custom_energy", s.handleCustomEnergy(version))
	mux.HandleFunc(prefix+"/health", func(w http.ResponseWriter, _ *http.Request) {
		writeLegacyJSON(w, http.StatusOK, compat.Success(map[string]any{"status": "ok", "api_version": int(version)}))
	})
}

func (s *Server) handleEncryptedSign(version apiVersion) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeLegacyJSON(w, http.StatusMethodNotAllowed, compat.Failure(compat.CodeBadRequest, "method not allowed"))
			return
		}
		values, envelope, ok := s.encryptedValues(w, r)
		if !ok {
			return
		}
		cmd := values["cmd"]
		if !compat.IsSignWhitelisted(cmd) {
			s.writeEncrypted(w, envelope, compat.Success(signData{}))
			return
		}
		data, err := s.sign(r.Context(), values, version)
		if err != nil {
			s.writeEncrypted(w, envelope, failureFromError(err))
			return
		}
		s.writeEncrypted(w, envelope, compat.Success(data))
	}
}

func (s *Server) handlePlainSign(version apiVersion) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		values, err := compat.ReadPlainValues(r)
		if err != nil {
			writeLegacyJSON(w, http.StatusBadRequest, compat.Failure(compat.CodeBadRequest, err.Error()))
			return
		}
		data, err := s.sign(r.Context(), values, version)
		if err != nil {
			writeLegacyJSON(w, statusFromError(err), failureFromError(err))
			return
		}
		writeLegacyJSON(w, http.StatusOK, compat.Success(data))
	}
}

func (s *Server) handleEncryptedEnergy(version apiVersion) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeLegacyJSON(w, http.StatusMethodNotAllowed, compat.Failure(compat.CodeBadRequest, "method not allowed"))
			return
		}
		values, envelope, ok := s.encryptedValues(w, r)
		if !ok {
			return
		}
		data, err := s.energy(r.Context(), values, version)
		if err != nil {
			s.writeEncrypted(w, envelope, failureFromError(err))
			return
		}
		s.writeEncrypted(w, envelope, compat.Success(data))
	}
}

func (s *Server) handlePlainEnergy(version apiVersion) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		values, err := compat.ReadPlainValues(r)
		if err != nil {
			writeLegacyJSON(w, http.StatusBadRequest, compat.Failure(compat.CodeBadRequest, err.Error()))
			return
		}
		data, err := s.energy(r.Context(), values, version)
		if err != nil {
			writeLegacyJSON(w, statusFromError(err), failureFromError(err))
			return
		}
		writeLegacyJSON(w, http.StatusOK, compat.Success(data))
	}
}

func (s *Server) handleCustomEnergy(version apiVersion) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		values, err := compat.ReadPlainValues(r)
		if err != nil {
			writeLegacyJSON(w, http.StatusBadRequest, compat.Failure(compat.CodeBadRequest, err.Error()))
			return
		}
		data, err := s.customEnergy(r.Context(), values, version)
		if err != nil {
			writeLegacyJSON(w, statusFromError(err), failureFromError(err))
			return
		}
		writeLegacyJSON(w, http.StatusOK, compat.Success(data))
	}
}

func (s *Server) encryptedValues(w http.ResponseWriter, r *http.Request) (map[string]string, *qcrypto.EncryptedEnvelope, bool) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeLegacyJSON(w, http.StatusBadRequest, compat.Failure(compat.CodeBadRequest, err.Error()))
		return nil, nil, false
	}
	plain, envelope, err := s.codec.DecryptEnvelope(body)
	if err != nil {
		writeLegacyJSON(w, http.StatusBadRequest, compat.Failure(compat.CodeBadRequest, err.Error()))
		return nil, nil, false
	}
	logPlainRequest(r.URL.Path, plain, nil)
	values, err := compat.ValuesFromJSON(plain)
	if err != nil {
		resp := failureFromError(err)
		s.writeEncrypted(w, envelope, resp)
		return nil, nil, false
	}
	for key, raw := range r.URL.Query() {
		if len(raw) > 0 {
			values[key] = raw[0]
		}
	}
	return values, envelope, true
}

func (s *Server) sign(ctx context.Context, values map[string]string, version apiVersion) (signData, error) {
	logPlainRequest("/signx", nil, values)
	if _, err := compat.Required(values, "uin"); err != nil {
		return signData{}, err
	}
	if _, err := compat.Required(values, "cmd"); err != nil {
		return signData{}, err
	}
	if _, err := compat.Required(values, "seq"); err != nil {
		return signData{}, err
	}
	if _, err := compat.Required(values, "buffer"); err != nil {
		return signData{}, err
	}
	protocolVersion := protocolVersionParam(values, version)
	params := url.Values{}
	copyParams(params, values, "key", "uin", "qua", "cmd", "seq", "buffer", "androidId", "android_id", "guid", "qimei36", "timeout")
	params.Set("version", s.defaultedProtocolVersion(protocolVersion))
	if params.Get("androidId") == "" && params.Get("android_id") == "" {
		params.Set("androidId", "01")
	}
	if params.Get("guid") == "" {
		params.Set("guid", "01")
	}
	s.applyAPIKey(params)
	resp, err := s.callUpstream(ctx, "/sign", params)
	if err != nil {
		return signData{}, err
	}
	var data upstreamSignData
	if len(resp.Data) > 0 && string(resp.Data) != "null" {
		if err := json.Unmarshal(resp.Data, &data); err != nil {
			return signData{}, err
		}
	}
	logSignResult(values, data)
	return signData{Extra: data.Extra, Sign: data.Sign, Token: data.Token}, nil
}

func (s *Server) energy(ctx context.Context, values map[string]string, version apiVersion) (string, error) {
	for _, key := range []string{"uin", "guid", "data"} {
		if _, err := compat.Required(values, key); err != nil {
			return "", err
		}
	}
	subCmd := compat.FirstNonEmpty(values, "sub_cmd", "subCmd")
	if subCmd == "" {
		return "", fmt.Errorf("Lack of param subCmd")
	}
	sdkVersion, err := sdkVersionParam(values, version)
	if err != nil {
		return "", err
	}
	salt, err := compat.EnergySaltHex(values["uin"], values["guid"], sdkVersion, subCmd, values["mode"])
	if err != nil {
		return "", err
	}
	params := url.Values{}
	copyParams(params, values, "key", "uin", "androidId", "android_id", "guid", "data", "timeout")
	params.Set("version", s.defaultedProtocolVersion(energyProtocolVersionParam(values, version)))
	params.Set("salt", salt)
	s.applyAPIKey(params)
	resp, err := s.callUpstream(ctx, "/energy", params)
	if err != nil {
		return "", err
	}
	var data string
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		return "", err
	}
	return data, nil
}

func (s *Server) customEnergy(ctx context.Context, values map[string]string, version apiVersion) (string, error) {
	for _, key := range []string{"uin", "data", "salt"} {
		if _, err := compat.Required(values, key); err != nil {
			return "", err
		}
	}
	params := url.Values{}
	copyParams(params, values, "key", "uin", "androidId", "android_id", "guid", "data", "salt", "timeout")
	params.Set("version", s.defaultedProtocolVersion(protocolVersionParam(values, version)))
	s.applyAPIKey(params)
	resp, err := s.callUpstream(ctx, "/custom_energy", params)
	if err != nil {
		return "", err
	}
	var data string
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		return "", err
	}
	return data, nil
}

func (s *Server) callUpstream(ctx context.Context, path string, params url.Values) (upstreamResponse, error) {
	target := *s.upstream
	target.Path = strings.TrimRight(target.Path, "/") + path
	target.RawQuery = params.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(nil))
	if err != nil {
		return upstreamResponse{}, err
	}
	status, body, err := s.doUpstream(req)
	var decoded upstreamResponse
	if err := json.Unmarshal(body, &decoded); err != nil {
		return upstreamResponse{}, fmt.Errorf("upstream returned non-json status=%d body=%s", status, strings.TrimSpace(string(body)))
	}
	if status >= 400 || decoded.Code != 0 {
		msg := decoded.Msg
		if msg == "" {
			msg = http.StatusText(status)
		}
		return upstreamResponse{}, upstreamError{status: status, code: decoded.Code, msg: msg}
	}
	return decoded, nil
}

func (s *Server) doUpstream(req *http.Request) (int, []byte, error) {
	if s.upstreamHandler != nil {
		rec := httptest.NewRecorder()
		s.upstreamHandler.ServeHTTP(rec, req)
		return rec.Code, rec.Body.Bytes(), nil
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

func (s *Server) writeEncrypted(w http.ResponseWriter, envelope *qcrypto.EncryptedEnvelope, response compat.LegacyResponse) {
	body, err := json.Marshal(response)
	if err != nil {
		writeLegacyJSON(w, http.StatusInternalServerError, compat.Failure(compat.CodeServerError, err.Error()))
		return
	}
	data, err := s.codec.EncryptForEnvelope(envelope, body)
	if err != nil {
		writeLegacyJSON(w, http.StatusInternalServerError, compat.Failure(compat.CodeServerError, err.Error()))
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) applyAPIKey(params url.Values) {
	if s.apiKey != "" && params.Get("key") == "" {
		params.Set("key", s.apiKey)
	}
}

func (s *Server) defaultedProtocolVersion(version string) string {
	if strings.TrimSpace(version) != "" {
		return strings.TrimSpace(version)
	}
	return s.defaultVersion
}

type upstreamError struct {
	status int
	code   int
	msg    string
}

func (e upstreamError) Error() string {
	if e.code != 0 {
		return e.msg + " (" + strconv.Itoa(e.code) + ")"
	}
	return e.msg
}

func failureFromError(err error) compat.LegacyResponse {
	var upstream upstreamError
	if errors.As(err, &upstream) {
		switch upstream.status {
		case http.StatusForbidden:
			return compat.Failure(compat.CodeForbidden, upstream.msg)
		case http.StatusUnauthorized:
			return compat.Failure(compat.CodeUnauthorized, upstream.msg)
		case http.StatusBadRequest:
			return compat.Failure(compat.CodeInvalidParams, upstream.msg)
		default:
			return compat.Failure(compat.CodeServerError, upstream.msg)
		}
	}
	return compat.Failure(compat.CodeInvalidParams, err.Error())
}

func statusFromError(err error) int {
	var upstream upstreamError
	if errors.As(err, &upstream) && upstream.status > 0 {
		return upstream.status
	}
	return http.StatusBadRequest
}

func writeLegacyJSON(w http.ResponseWriter, status int, response compat.LegacyResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(response)
}

func copyParams(out url.Values, values map[string]string, keys ...string) {
	for _, key := range keys {
		if value := strings.TrimSpace(values[key]); value != "" {
			out.Set(key, value)
		}
	}
	if out.Get("androidId") == "" {
		if value := strings.TrimSpace(values["android_id"]); value != "" {
			out.Set("androidId", value)
		}
	}
	if out.Get("version") == "" {
		return
	}
}

func sdkVersionParam(values map[string]string, version apiVersion) (string, error) {
	keys := []string{"sdk_version", "sdkVersion"}
	if version == apiV1 {
		keys = append(keys, "version")
	}
	value := compat.FirstNonEmpty(values, keys...)
	if value == "" {
		return "", fmt.Errorf("Lack of param sdk_version")
	}
	return value, nil
}

func protocolVersionParam(values map[string]string, version apiVersion) string {
	return compat.FirstNonEmpty(values, "version", "qsign_version", "protocol_version")
}

func energyProtocolVersionParam(values map[string]string, version apiVersion) string {
	if version == apiV1 {
		return compat.FirstNonEmpty(values, "qsign_version", "protocol_version")
	}
	return protocolVersionParam(values, version)
}

func (v apiVersion) String() string {
	switch v {
	case apiV2:
		return "v2"
	default:
		return "v1"
	}
}

func DecodeHexForTest(raw string) []byte {
	data, _ := hex.DecodeString(raw)
	return data
}

func logPlainRequest(path string, body []byte, values map[string]string) {
	if os.Getenv("QRAPI_COMPAT_LOG_PLAIN") != "1" {
		return
	}
	switch {
	case len(body) > 0:
		fmt.Printf("[qrapi-compat] plaintext %s body=%s\n", path, strings.TrimSpace(string(body)))
	case values != nil:
		encoded, _ := json.Marshal(values)
		fmt.Printf("[qrapi-compat] plaintext %s values=%s\n", path, encoded)
	}
}

func logSignResult(values map[string]string, data upstreamSignData) {
	if os.Getenv("QRAPI_COMPAT_LOG_PLAIN") != "1" && os.Getenv("QRAPI_COMPAT_LOG_SIGN_RESULT") != "1" {
		return
	}
	fmt.Printf("[qrapi-compat] sign result cmd=%s seq=%s bitLen=%d bit=%s signLen=%d extraLen=%d tokenLen=%d\n",
		values["cmd"],
		values["seq"],
		len(data.Bit),
		data.Bit,
		len(data.Sign)/2,
		len(data.Extra)/2,
		len(data.Token)/2,
	)
}
