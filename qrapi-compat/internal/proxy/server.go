package proxy

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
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

type StatsRecorder interface {
	RecordQrapiRequest(route, method string, status, code int, elapsed time.Duration, values map[string]string, occurredAt time.Time)
}

type Config struct {
	Upstream            string
	UpstreamHandler     http.Handler
	APIKey              string
	DefaultVersion      string
	PortDefaultVersions map[string]string
	Timeout             time.Duration
	Client              *http.Client
	StatsRecorder       StatsRecorder
	TrustNginxIP        bool
}

type Server struct {
	upstream            *url.URL
	upstreamHandler     http.Handler
	apiKey              string
	defaultVersion      string
	portDefaultVersions map[string]string
	client              *http.Client
	codec               *qcrypto.EnvelopeCodec
	statsRecorder       StatsRecorder
	trustNginxIP        bool
}

type upstreamResponse struct {
	Code int             `json:"code"`
	Msg  string          `json:"msg"`
	Data json.RawMessage `json:"data"`
}

type upstreamSignData struct {
	Sign            string           `json:"sign"`
	Extra           string           `json:"extra"`
	Token           string           `json:"token"`
	O3DID           string           `json:"o3did"`
	Bit             string           `json:"bit"`
	Version         string           `json:"version"`
	RequestCallback []callbackPacket `json:"requestCallback"`
	Timing          json.RawMessage  `json:"timing"`
}

type signData struct {
	Extra           string           `json:"extra"`
	Sign            string           `json:"sign"`
	Token           string           `json:"token"`
	O3DID           string           `json:"o3did,omitempty"`
	RequestCallback []callbackPacket `json:"requestCallback,omitempty"`
	Bit             string           `json:"bit,omitempty"`
	Version         string           `json:"version,omitempty"`
	Timing          json.RawMessage  `json:"timing,omitempty"`
}

type callbackPacket struct {
	Cmd        string `json:"cmd"`
	Body       string `json:"body"`
	CallbackID int64  `json:"callback_id"`
}

type serverResponse struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data any    `json:"data,omitempty"`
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
	portDefaultVersions := make(map[string]string, len(cfg.PortDefaultVersions))
	for port, version := range cfg.PortDefaultVersions {
		port = strings.TrimSpace(port)
		version = strings.TrimSpace(version)
		if port != "" && version != "" {
			portDefaultVersions[port] = version
		}
	}
	statsRecorder := cfg.StatsRecorder
	if cfg.UpstreamHandler != nil {
		// Embedded qsign writes native request stats through the same collector.
		// Keeping qrapi stats here would duplicate every qsign-backed request.
		statsRecorder = nil
	}
	return &Server{
		upstream:            upstream,
		upstreamHandler:     cfg.UpstreamHandler,
		apiKey:              cfg.APIKey,
		defaultVersion:      defaultVersion,
		portDefaultVersions: portDefaultVersions,
		client:              client,
		codec:               codec,
		statsRecorder:       statsRecorder,
		trustNginxIP:        cfg.TrustNginxIP,
	}, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/qsign/", s.qsignPrefixHandler("/qsign"))
	mux.Handle("/qsign", s.qsignPrefixHandler("/qsign"))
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
	return s.withStats(mux)
}

func (s *Server) registerVersionedRoutes(mux *http.ServeMux, prefix string, version apiVersion) {
	mux.HandleFunc(prefix+"/sign", s.handleEncryptedSign(version))
	mux.HandleFunc(prefix+"/signx", s.handlePlainSign(version))
	mux.HandleFunc(prefix+"/energy", s.handleEncryptedEnergy(version))
	mux.HandleFunc(prefix+"/energyx", s.handlePlainEnergy(version))
	if version == apiV2 {
		mux.HandleFunc(prefix+"/custom_energy", s.handleEncryptedCustomEnergy(version))
		mux.HandleFunc(prefix+"/custom_energyx", s.handleCustomEnergy(version))
		mux.HandleFunc(prefix+"/health", s.handleEncryptedHealth())
		mux.HandleFunc(prefix+"/healthx", func(w http.ResponseWriter, _ *http.Request) {
			writeServerJSON(w, http.StatusOK, serverResponse{Code: 0, Msg: "ok"})
		})
		mux.HandleFunc(prefix, s.v2ServerAPIHandler(prefix))
		mux.HandleFunc(prefix+"/", s.v2ServerAPIHandler(prefix))
	} else {
		mux.HandleFunc(prefix+"/custom_energy", s.handleCustomEnergy(version))
		mux.HandleFunc(prefix+"/health", func(w http.ResponseWriter, _ *http.Request) {
			writeLegacyJSON(w, http.StatusOK, compat.Success(map[string]any{"status": "ok", "api_version": int(version)}))
		})
	}
}

func (s *Server) qsignPrefixHandler(prefix string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ok bool
		r, ok = s.authorizeQSignPrefix(w, r)
		if !ok {
			return
		}
		r2 := new(http.Request)
		*r2 = *r
		r2.URL = copyRequestURL(r.URL)
		r2.URL.Path = stripQSignPrefix(r.URL.Path, prefix)
		if r.URL.RawPath != "" {
			r2.URL.RawPath = stripQSignPrefix(r.URL.RawPath, prefix)
		}
		s.prepareUpstreamRequest(r2, r)
		if s.upstreamHandler != nil {
			s.upstreamHandler.ServeHTTP(w, r2)
			return
		}
		s.proxyQSign(w, r2)
	})
}

func (s *Server) authorizeQSignPrefix(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	expected := strings.TrimSpace(s.apiKey)
	if expected == "" {
		return r, true
	}
	values, r2 := requestValuesPreserveBody(r)
	got := firstNonEmpty(values["key"], values["apiKey"], values["api_key"], r.Header.Get("X-API-Key"), r.Header.Get("X-QSign-Key"), r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(got), "bearer ") {
		got = strings.TrimSpace(got[7:])
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1 {
		return r2, true
	}
	writeLegacyJSON(w, http.StatusForbidden, compat.Failure(compat.CodeForbidden, "Wrong API key."))
	return r2, false
}

func (s *Server) authorizeValues(w http.ResponseWriter, r *http.Request, values map[string]string) bool {
	expected := strings.TrimSpace(s.apiKey)
	if expected == "" {
		return true
	}
	got := firstNonEmpty(values["key"], values["apiKey"], values["api_key"], r.Header.Get("X-API-Key"), r.Header.Get("X-QSign-Key"), r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(got), "bearer ") {
		got = strings.TrimSpace(got[7:])
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1 {
		return true
	}
	writeLegacyJSON(w, http.StatusForbidden, compat.Failure(compat.CodeForbidden, "Wrong API key."))
	return false
}

func stripQSignPrefix(path, prefix string) string {
	stripped := strings.TrimPrefix(path, prefix)
	if stripped == "" {
		return "/"
	}
	if !strings.HasPrefix(stripped, "/") {
		return "/" + stripped
	}
	return stripped
}

func copyRequestURL(u *url.URL) *url.URL {
	if u == nil {
		return &url.URL{}
	}
	v := *u
	return &v
}

func (s *Server) prepareUpstreamRequest(dst *http.Request, src *http.Request) {
	if dst == nil {
		return
	}
	if dst.Header == nil {
		dst.Header = make(http.Header)
	}
	ip := s.clientIP(src)
	dst.Header.Del("X-Forwarded-For")
	dst.Header.Del("X-Real-IP")
	if ip == "" {
		return
	}
	dst.Header.Set("X-Forwarded-For", ip)
	dst.Header.Set("X-Real-IP", ip)
	if dst.RemoteAddr == "" && src != nil {
		dst.RemoteAddr = src.RemoteAddr
	}
}

func (s *Server) clientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if s != nil && s.trustNginxIP {
		forwarded := strings.TrimSpace(r.Header.Get("X-Forwarded-For"))
		if forwarded != "" {
			for _, part := range strings.Split(forwarded, ",") {
				if ip := normalizeIP(part); ip != "" {
					return ip
				}
			}
		}
		if ip := normalizeIP(r.Header.Get("X-Real-IP")); ip != "" {
			return ip
		}
	}
	return normalizeIP(r.RemoteAddr)
}

func normalizeIP(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.Trim(raw, "[]")
	if parsed := net.ParseIP(raw); parsed != nil {
		return parsed.String()
	}
	return raw
}

func (s *Server) v2ServerAPIHandler(prefix string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r2 := new(http.Request)
		*r2 = *r
		r2.URL = copyRequestURL(r.URL)
		r2.URL.Path = stripQSignPrefix(r.URL.Path, prefix)
		if r2.URL.Path == "/" {
			s.prepareUpstreamRequest(r2, r)
			if s.upstreamHandler != nil {
				s.upstreamHandler.ServeHTTP(w, r2)
				return
			}
			s.proxyQSign(w, r2)
			return
		}
		if strings.HasSuffix(r2.URL.Path, "x") {
			r2.URL.Path = strings.TrimSuffix(r2.URL.Path, "x")
			if r.URL.RawPath != "" {
				r2.URL.RawPath = strings.TrimSuffix(stripQSignPrefix(r.URL.RawPath, prefix), "x")
			}
			var ok bool
			r2, ok = s.authorizeQSignPrefix(w, r2)
			if !ok {
				return
			}
			s.prepareUpstreamRequest(r2, r)
			if s.upstreamHandler != nil {
				s.upstreamHandler.ServeHTTP(w, r2)
				return
			}
			s.proxyQSign(w, r2)
			return
		}
		if r2.URL.Path == "/signx" {
			r2.URL.Path = "/sign"
		}
		if r2.URL.Path == "/energyx" {
			r2.URL.Path = "/energy"
		}
		if r.URL.RawPath != "" {
			r2.URL.RawPath = stripQSignPrefix(r.URL.RawPath, prefix)
		}
		s.proxyEncryptedQSign(w, r2)
	}
}

func (s *Server) proxyQSign(w http.ResponseWriter, r *http.Request) {
	target := *s.upstream
	target.Path = strings.TrimRight(target.Path, "/") + r.URL.Path
	target.RawPath = ""
	target.RawQuery = r.URL.RawQuery
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	req.Header = r.Header.Clone()
	s.prepareUpstreamRequest(req, r)
	resp, err := s.client.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for key, values := range resp.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (s *Server) proxyEncryptedQSign(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeLegacyJSON(w, http.StatusMethodNotAllowed, compat.Failure(compat.CodeBadRequest, "method not allowed"))
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeLegacyJSON(w, http.StatusBadRequest, compat.Failure(compat.CodeBadRequest, err.Error()))
		return
	}
	plain, envelope, err := s.codec.DecryptEnvelope(body)
	if err != nil {
		writeLegacyJSON(w, http.StatusBadRequest, compat.Failure(compat.CodeBadRequest, err.Error()))
		return
	}
	logPlainRequest(r.URL.Path, plain, nil)
	values, err := compat.ValuesFromJSON(plain)
	if err != nil {
		values = map[string]string{}
	}
	for key, raw := range r.URL.Query() {
		if len(raw) > 0 {
			values[key] = raw[0]
		}
	}
	recordStatsValues(w, values)

	target := *s.upstream
	target.Path = strings.TrimRight(target.Path, "/") + r.URL.Path
	target.RawPath = ""
	target.RawQuery = r.URL.RawQuery
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, target.String(), bytes.NewReader(s.encryptedUpstreamBody(plain)))
	if err != nil {
		writeLegacyJSON(w, http.StatusBadGateway, compat.Failure(compat.CodeServerError, err.Error()))
		return
	}
	req.Header = r.Header.Clone()
	req.Header.Set("Content-Type", "application/json")
	s.prepareUpstreamRequest(req, r)
	status, responseBody, err := s.doUpstream(req)
	if err != nil {
		writeLegacyJSON(w, http.StatusBadGateway, compat.Failure(compat.CodeServerError, err.Error()))
		return
	}
	s.writeEncryptedRaw(w, envelope, responseBody, status)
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
		defer func() { recordStatsValues(w, values) }()
		cmd := values["cmd"]
		if !compat.IsSignWhitelisted(cmd) {
			s.ensureProtocolVersion(r, values, version)
			s.writeEncrypted(w, envelope, compat.Success(signData{}))
			return
		}
		data, err := s.sign(r.Context(), r, values, version)
		if err != nil {
			s.writeEncrypted(w, envelope, signFailureFromError(err))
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
		recordStatsValues(w, values)
		defer func() { recordStatsValues(w, values) }()
		data, err := s.sign(r.Context(), r, values, version)
		if err != nil {
			s.writePlainError(w, version, err)
			return
		}
		s.writePlainSuccess(w, version, data)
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
		defer func() { recordStatsValues(w, values) }()
		data, err := s.energy(r.Context(), r, values, version)
		if err != nil {
			s.writeEncrypted(w, envelope, failureFromError(err))
			return
		}
		s.writeEncrypted(w, envelope, compat.Success(data))
	}
}

func (s *Server) handleEncryptedCustomEnergy(version apiVersion) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeLegacyJSON(w, http.StatusMethodNotAllowed, compat.Failure(compat.CodeBadRequest, "method not allowed"))
			return
		}
		values, envelope, ok := s.encryptedValues(w, r)
		if !ok {
			return
		}
		defer func() { recordStatsValues(w, values) }()
		data, err := s.customEnergy(r.Context(), r, values, version)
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
		recordStatsValues(w, values)
		defer func() { recordStatsValues(w, values) }()
		data, err := s.energy(r.Context(), r, values, version)
		if err != nil {
			s.writePlainError(w, version, err)
			return
		}
		s.writePlainSuccess(w, version, data)
	}
}

func (s *Server) handleEncryptedHealth() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeLegacyJSON(w, http.StatusMethodNotAllowed, compat.Failure(compat.CodeBadRequest, "method not allowed"))
			return
		}
		_, envelope, ok := s.encryptedValues(w, r)
		if !ok {
			return
		}
		s.writeEncryptedRaw(w, envelope, []byte(`{"code":0,"msg":"ok"}`), http.StatusOK)
	}
}

func (s *Server) handleCustomEnergy(version apiVersion) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		values, err := compat.ReadPlainValues(r)
		if err != nil {
			writeLegacyJSON(w, http.StatusBadRequest, compat.Failure(compat.CodeBadRequest, err.Error()))
			return
		}
		recordStatsValues(w, values)
		defer func() { recordStatsValues(w, values) }()
		data, err := s.customEnergy(r.Context(), r, values, version)
		if err != nil {
			s.writePlainError(w, version, err)
			return
		}
		s.writePlainSuccess(w, version, data)
	}
}

func (s *Server) writePlainSuccess(w http.ResponseWriter, version apiVersion, data any) {
	if version == apiV2 {
		writeServerJSON(w, http.StatusOK, serverResponse{Code: 0, Msg: "success", Data: data})
		return
	}
	writeLegacyJSON(w, http.StatusOK, compat.Success(data))
}

func (s *Server) writePlainError(w http.ResponseWriter, version apiVersion, err error) {
	status := statusFromError(err)
	if version == apiV2 {
		writeServerJSON(w, status, serverFailureFromError(err))
		return
	}
	writeLegacyJSON(w, status, failureFromError(err))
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
	recordStatsValues(w, values)
	return values, envelope, true
}

func (s *Server) sign(ctx context.Context, r *http.Request, values map[string]string, version apiVersion) (signData, error) {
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
	params := url.Values{}
	copyParams(params, values, "key", "uin", "qua", "cmd", "seq", "buffer", "androidId", "android_id", "guid", "qimei36", "timeout")
	params.Set("version", s.ensureProtocolVersion(r, values, version))
	if params.Get("androidId") == "" && params.Get("android_id") == "" {
		params.Set("androidId", "01")
	}
	if params.Get("guid") == "" {
		params.Set("guid", "01")
	}
	s.applyAPIKey(params)
	resp, err := s.callUpstream(ctx, r, "/sign", params)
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
	out := signData{Extra: data.Extra, Sign: data.Sign, Token: data.Token}
	if version == apiV2 {
		out.O3DID = data.O3DID
		out.RequestCallback = data.RequestCallback
		out.Bit = data.Bit
		out.Version = data.Version
		out.Timing = data.Timing
	}
	return out, nil
}

func (s *Server) energy(ctx context.Context, r *http.Request, values map[string]string, version apiVersion) (string, error) {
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
	params.Set("version", s.defaultedProtocolVersion(r, energyProtocolVersionParam(values, version)))
	values["version"] = params.Get("version")
	params.Set("salt", salt)
	s.applyAPIKey(params)
	resp, err := s.callUpstream(ctx, r, "/energy", params)
	if err != nil {
		return "", err
	}
	var data string
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		return "", err
	}
	return data, nil
}

func (s *Server) customEnergy(ctx context.Context, r *http.Request, values map[string]string, version apiVersion) (string, error) {
	for _, key := range []string{"uin", "data", "salt"} {
		if _, err := compat.Required(values, key); err != nil {
			return "", err
		}
	}
	params := url.Values{}
	copyParams(params, values, "key", "uin", "androidId", "android_id", "guid", "data", "salt", "timeout")
	params.Set("version", s.defaultedProtocolVersion(r, energyProtocolVersionParam(values, version)))
	values["version"] = params.Get("version")
	s.applyAPIKey(params)
	resp, err := s.callUpstream(ctx, r, "/custom_energy", params)
	if err != nil {
		return "", err
	}
	var data string
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		return "", err
	}
	return data, nil
}

func (s *Server) callUpstream(ctx context.Context, source *http.Request, path string, params url.Values) (upstreamResponse, error) {
	target := *s.upstream
	target.Path = strings.TrimRight(target.Path, "/") + path
	target.RawQuery = params.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(nil))
	if err != nil {
		return upstreamResponse{}, err
	}
	s.prepareUpstreamRequest(req, source)
	status, body, err := s.doUpstream(req)
	if err != nil {
		logCompatUpstreamError(path, params, 0, 0, err.Error())
		return upstreamResponse{}, err
	}
	var decoded upstreamResponse
	if err := json.Unmarshal(body, &decoded); err != nil {
		logCompatUpstreamError(path, params, status, 0, "non-json: "+strings.TrimSpace(string(body)))
		return upstreamResponse{}, fmt.Errorf("upstream returned non-json status=%d body=%s", status, strings.TrimSpace(string(body)))
	}
	if status >= 400 || decoded.Code != 0 {
		msg := decoded.Msg
		if msg == "" {
			msg = http.StatusText(status)
		}
		logCompatUpstreamError(path, params, status, decoded.Code, msg)
		return upstreamResponse{}, upstreamError{status: status, code: decoded.Code, msg: msg}
	}
	return decoded, nil
}

func logCompatUpstreamError(path string, params url.Values, status int, code int, msg string) {
	log.Printf("[qrapi-compat] upstream error path=%s status=%d code=%d uin=%s version=%s cmd=%s data=%s err=%s",
		path,
		status,
		code,
		params.Get("uin"),
		params.Get("version"),
		params.Get("cmd"),
		params.Get("data"),
		msg,
	)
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

type statsResponseWriter struct {
	http.ResponseWriter
	status int
	code   int
	values map[string]string
}

func (w *statsResponseWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statsResponseWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.recordBusinessCode(data)
	return w.ResponseWriter.Write(data)
}

func (w *statsResponseWriter) recordBusinessCode(data []byte) {
	if w.code != -1 || len(data) == 0 {
		return
	}
	var decoded struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(data, &decoded); err == nil {
		w.code = decoded.Code
	}
}

func recordBusinessCode(w http.ResponseWriter, code int) {
	if sw, ok := w.(*statsResponseWriter); ok {
		sw.code = code
	}
}

func recordStatsValues(w http.ResponseWriter, values map[string]string) {
	if sw, ok := w.(*statsResponseWriter); ok {
		sw.mergeValues(values)
	}
}

func (w *statsResponseWriter) mergeValues(values map[string]string) {
	if len(values) == 0 {
		return
	}
	if w.values == nil {
		w.values = map[string]string{}
	}
	for key, value := range values {
		if strings.TrimSpace(value) != "" {
			w.values[key] = value
		}
	}
}

func (s *Server) withStats(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s == nil || s.statsRecorder == nil || shouldSkipStats(r) {
			next.ServeHTTP(w, r)
			return
		}
		started := time.Now()
		values, r2 := valuesForStats(r)
		sw := &statsResponseWriter{ResponseWriter: w, code: -1, values: values}
		next.ServeHTTP(sw, r2)
		status := sw.status
		if status == 0 {
			status = http.StatusOK
		}
		s.statsRecorder.RecordQrapiRequest(routeForStats(r), r.Method, status, sw.code, time.Since(started), sw.values, started)
	})
}

func shouldSkipStats(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	path := r.URL.Path
	return strings.HasPrefix(path, "/qsign/") || path == "/qsign" || path == "/"
}

func valuesForStats(r *http.Request) (map[string]string, *http.Request) {
	return requestValuesPreserveBody(r)
}

func requestValuesPreserveBody(r *http.Request) (map[string]string, *http.Request) {
	if r == nil {
		return map[string]string{}, r
	}
	if r.Method == http.MethodGet || r.Body == nil {
		values, err := compat.ReadPlainValues(r)
		if err != nil {
			return map[string]string{}, r
		}
		return values, r
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return map[string]string{}, r
	}
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	r2 := new(http.Request)
	*r2 = *r
	r2.Body = io.NopCloser(bytes.NewReader(body))
	values, err := compat.ReadPlainValues(r2)
	if err != nil {
		values = map[string]string{}
	}
	r2.Body = io.NopCloser(bytes.NewReader(body))
	return values, r2
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func routeForStats(r *http.Request) string {
	if r == nil || r.URL == nil || r.URL.Path == "" {
		return "/"
	}
	return r.URL.Path
}

func (s *Server) writeEncrypted(w http.ResponseWriter, envelope *qcrypto.EncryptedEnvelope, response compat.LegacyResponse) {
	recordBusinessCode(w, response.Code)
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

func (s *Server) writeEncryptedRaw(w http.ResponseWriter, envelope *qcrypto.EncryptedEnvelope, body []byte, status int) {
	var decoded struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(body, &decoded); err == nil {
		recordBusinessCode(w, decoded.Code)
	}
	data, err := s.codec.EncryptForEnvelope(envelope, body)
	if err != nil {
		writeLegacyJSON(w, http.StatusInternalServerError, compat.Failure(compat.CodeServerError, err.Error()))
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func (s *Server) applyAPIKey(params url.Values) {
	if s.apiKey != "" {
		params.Set("key", s.apiKey)
	}
}

func (s *Server) encryptedUpstreamBody(plain []byte) []byte {
	apiKey := strings.TrimSpace(s.apiKey)
	if apiKey == "" {
		return plain
	}
	var payload map[string]any
	if err := json.Unmarshal(plain, &payload); err != nil {
		return plain
	}
	payload["key"] = apiKey
	body, err := json.Marshal(payload)
	if err != nil {
		return plain
	}
	return body
}

func (s *Server) defaultedProtocolVersion(r *http.Request, version string) string {
	if strings.TrimSpace(version) != "" {
		return strings.TrimSpace(version)
	}
	if r != nil {
		if port := requestPort(r); port != "" {
			if version := s.portDefaultVersions[port]; version != "" {
				return version
			}
		}
	}
	return s.defaultVersion
}

func (s *Server) ensureProtocolVersion(r *http.Request, values map[string]string, version apiVersion) string {
	protocolVersion := s.defaultedProtocolVersion(r, protocolVersionParam(values, version))
	if values != nil {
		values["version"] = protocolVersion
	}
	return protocolVersion
}

func requestPort(r *http.Request) string {
	host := r.Host
	if host == "" && r.URL != nil {
		host = r.URL.Host
	}
	if _, port, err := net.SplitHostPort(host); err == nil {
		return port
	}
	if strings.HasPrefix(host, ":") && len(host) > 1 {
		return strings.TrimPrefix(host, ":")
	}
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && addr != nil {
		if _, port, err := net.SplitHostPort(addr.String()); err == nil {
			return port
		}
	}
	return ""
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

func signFailureFromError(err error) compat.LegacyResponse {
	resp := failureFromError(err)
	return compat.FailureWithData(resp.Code, resp.Message, signData{})
}

func serverFailureFromError(err error) serverResponse {
	var upstream upstreamError
	if errors.As(err, &upstream) {
		code := upstream.code
		if code == 0 {
			code = upstream.status
		}
		if code == 0 {
			code = http.StatusInternalServerError
		}
		return serverResponse{Code: code, Msg: upstream.msg}
	}
	return serverResponse{Code: http.StatusBadRequest, Msg: err.Error()}
}

func statusFromError(err error) int {
	var upstream upstreamError
	if errors.As(err, &upstream) && upstream.status > 0 {
		return upstream.status
	}
	return http.StatusBadRequest
}

func writeLegacyJSON(w http.ResponseWriter, status int, response compat.LegacyResponse) {
	recordBusinessCode(w, response.Code)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(response)
}

func writeServerJSON(w http.ResponseWriter, status int, response serverResponse) {
	recordBusinessCode(w, response.Code)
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
	keys := []string{"sdk_version", "sdkVersion", "version"}
	value := compat.FirstNonEmpty(values, keys...)
	if value == "" {
		return "", fmt.Errorf("Lack of param version")
	}
	return value, nil
}

func protocolVersionParam(values map[string]string, version apiVersion) string {
	return compat.FirstNonEmpty(values, "version", "qsign_version", "protocol_version")
}

func energyProtocolVersionParam(values map[string]string, version apiVersion) string {
	return compat.FirstNonEmpty(values, "qsign_version", "protocol_version")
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
