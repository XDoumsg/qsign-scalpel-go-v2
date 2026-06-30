package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"qsign/internal/env"
	"qsign/internal/qq"
	"qsign/internal/session"
	"qsign/internal/sign"
)

const defaultTimeoutSeconds = 10

type Session interface {
	Sign(context.Context, sign.Request) (*sign.Result, error)
	Energy(context.Context, qq.EnergyRequest) ([]byte, error)
	GetEst(context.Context) ([]byte, error)
	GetXwDebugID(context.Context, string) ([]byte, error)
	ByteData(context.Context, qq.ByteDataRequest) ([]byte, error)
}

type SessionFetcher interface {
	Fetch(context.Context, env.Data, string) (Session, error)
}

type FetchFunc func(context.Context, env.Data, string) (Session, error)

func (f FetchFunc) Fetch(ctx context.Context, envData env.Data, version string) (Session, error) {
	return f(ctx, envData, version)
}

type Server struct {
	FetchSession FetchFunc
	Timeout      int
	APIKey       string
}

type response struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data any    `json:"data,omitempty"`
}

type signResponse struct {
	Sign  string `json:"sign"`
	Extra string `json:"extra"`
	Token string `json:"token"`
}

type bytesResponse struct {
	Hex    string `json:"hex"`
	Length int    `json:"length"`
}

func New(fetch FetchFunc) *Server {
	return &Server{FetchSession: fetch, Timeout: defaultTimeoutSeconds}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/sign", getOrPost(s.handleSign))
	mux.HandleFunc("/energy", getOrPost(s.handleEnergy))
	mux.HandleFunc("/est", getOrPost(s.handleEst))
	mux.HandleFunc("/xwdebug", getOrPost(s.handleXwDebug))
	mux.HandleFunc("/bytedata", getOrPost(s.handleByteData))
	mux.HandleFunc("/health", getOrPost(s.handleHealth))
	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: "ok"})
}

func (s *Server) handleSign(w http.ResponseWriter, r *http.Request) {
	values, ok := s.valuesOrError(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, values) {
		return
	}
	ctx, cancel := s.context(r)
	defer cancel()
	sess, input, ok := s.fetchSession(w, ctx, values)
	if !ok {
		return
	}
	buffer, ok := decodeHexParam(w, values, "buffer", "bufferHex", "body")
	if !ok {
		return
	}
	seq, ok := int32Param(w, values, "seq", 10001)
	if !ok {
		return
	}
	signUIN := firstNonEmpty(values["signUin"], values["sign_uin"], values["uin"])
	result, err := sess.Sign(ctx, sign.Request{
		Qua:    firstNonEmpty(values["qua"]),
		Cmd:    firstNonEmpty(values["cmd"], "wtlogin.login"),
		Buffer: buffer,
		Seq:    seq,
		UIN:    signUIN,
	})
	if err != nil {
		writeError(w, err)
		return
	}
	_ = input
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: "success", Data: signResponse{
		Sign:  hex.EncodeToString(result.Sign),
		Extra: hex.EncodeToString(result.Extra),
		Token: hex.EncodeToString(result.Token),
	}})
}

func (s *Server) handleEnergy(w http.ResponseWriter, r *http.Request) {
	values, ok := s.valuesOrError(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, values) {
		return
	}
	ctx, cancel := s.context(r)
	defer cancel()
	sess, _, ok := s.fetchSession(w, ctx, values)
	if !ok {
		return
	}
	salt, ok := decodeHexParam(w, values, "salt", "saltHex", "buffer", "bufferHex")
	if !ok {
		return
	}
	result, err := sess.Energy(ctx, qq.EnergyRequest{
		Data: firstNonEmpty(values["data"], values["cmd"], "wtlogin.login"),
		Salt: salt,
	})
	if err != nil {
		writeError(w, err)
		return
	}
	writeBytesResult(w, result)
}

func (s *Server) handleEst(w http.ResponseWriter, r *http.Request) {
	values, ok := s.valuesOrError(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, values) {
		return
	}
	ctx, cancel := s.context(r)
	defer cancel()
	sess, _, ok := s.fetchSession(w, ctx, values)
	if !ok {
		return
	}
	result, err := sess.GetEst(ctx)
	if err != nil {
		writeError(w, err)
		return
	}
	writeBytesResult(w, result)
}

func (s *Server) handleXwDebug(w http.ResponseWriter, r *http.Request) {
	values, ok := s.valuesOrError(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, values) {
		return
	}
	ctx, cancel := s.context(r)
	defer cancel()
	sess, _, ok := s.fetchSession(w, ctx, values)
	if !ok {
		return
	}
	result, err := sess.GetXwDebugID(ctx, firstNonEmpty(values["signUin"], values["sign_uin"], values["uin"]))
	if err != nil {
		writeError(w, err)
		return
	}
	writeBytesResult(w, result)
}

func (s *Server) handleByteData(w http.ResponseWriter, r *http.Request) {
	values, ok := s.valuesOrError(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, values) {
		return
	}
	ctx, cancel := s.context(r)
	defer cancel()
	sess, input, ok := s.fetchSession(w, ctx, values)
	if !ok {
		return
	}
	salt, ok := decodeHexParam(w, values, "salt", "saltHex", "buffer", "bufferHex")
	if !ok {
		return
	}
	result, err := sess.ByteData(ctx, qq.ByteDataRequest{
		UIN:  firstNonEmpty(values["signUin"], values["sign_uin"], values["uin"]),
		Data: firstNonEmpty(values["data"], values["cmd"], "wtlogin.login"),
		Salt: salt,
		GUID: firstNonEmpty(values["guid"], input.GUID),
	})
	if err != nil {
		writeError(w, err)
		return
	}
	writeBytesResult(w, result)
}

func (s *Server) fetchSession(w http.ResponseWriter, ctx context.Context, values map[string]string) (Session, env.Data, bool) {
	if s.FetchSession == nil {
		writeJSON(w, http.StatusInternalServerError, response{Code: 500, Msg: "session fetcher is not configured"})
		return nil, env.Data{}, false
	}
	uin, ok := int64Required(w, values, "uin")
	if !ok {
		return nil, env.Data{}, false
	}
	input := env.Data{
		UIN:       uin,
		AndroidID: firstNonEmpty(values["android_id"], values["androidId"]),
		GUID:      firstNonEmpty(values["guid"]),
		Qimei36:   firstNonEmpty(values["qimei36"]),
	}
	version := firstNonEmpty(values["version"])
	sess, err := s.FetchSession(ctx, input, version)
	if err != nil {
		writeError(w, err)
		return nil, input, false
	}
	return sess, input, true
}

func (s *Server) context(r *http.Request) (context.Context, context.CancelFunc) {
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = defaultTimeoutSeconds
	}
	return context.WithTimeout(r.Context(), timeSeconds(timeout))
}

func (s *Server) valuesOrError(w http.ResponseWriter, r *http.Request) (map[string]string, bool) {
	values, err := readValues(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, response{Code: 400, Msg: err.Error()})
		return nil, false
	}
	return values, true
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request, values map[string]string) bool {
	want := strings.TrimSpace(s.APIKey)
	if want == "" {
		return true
	}
	got := firstNonEmpty(
		values["key"],
		values["apiKey"],
		values["api_key"],
		r.Header.Get("X-API-Key"),
		bearerToken(r.Header.Get("Authorization")),
	)
	if got == want {
		return true
	}
	writeJSON(w, http.StatusForbidden, response{Code: 403, Msg: "Wrong API key."})
	return false
}

func writeBytesResult(w http.ResponseWriter, data []byte) {
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: "success", Data: bytesResponse{
		Hex:    hex.EncodeToString(data),
		Length: len(data),
	}})
}

func readValues(r *http.Request) (map[string]string, error) {
	out := map[string]string{}
	for key, values := range r.URL.Query() {
		if len(values) > 0 {
			out[key] = values[0]
		}
	}
	if r.Method == http.MethodGet || r.Body == nil {
		return out, nil
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	body = []byte(strings.TrimSpace(string(body)))
	if len(body) == 0 {
		return out, nil
	}
	contentType := r.Header.Get("Content-Type")
	if strings.Contains(contentType, "application/json") || body[0] == '{' {
		var raw map[string]any
		if err := json.Unmarshal(body, &raw); err != nil {
			return nil, fmt.Errorf("parse json body: %w", err)
		}
		for key, value := range raw {
			switch v := value.(type) {
			case string:
				out[key] = v
			case float64:
				out[key] = strconv.FormatInt(int64(v), 10)
			case bool:
				out[key] = strconv.FormatBool(v)
			default:
				encoded, _ := json.Marshal(v)
				out[key] = string(encoded)
			}
		}
		return out, nil
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, fmt.Errorf("parse form body: %w", err)
	}
	for key, values := range form {
		if len(values) > 0 {
			out[key] = values[0]
		}
	}
	return out, nil
}

func int64Required(w http.ResponseWriter, values map[string]string, key string) (int64, bool) {
	raw := strings.TrimSpace(values[key])
	if raw == "" {
		writeJSON(w, http.StatusBadRequest, response{Code: 400, Msg: "Lack of param " + key})
		return 0, false
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, response{Code: 400, Msg: "invalid parameter: " + key})
		return 0, false
	}
	return value, true
}

func int32Param(w http.ResponseWriter, values map[string]string, key string, fallback int32) (int32, bool) {
	raw := strings.TrimSpace(values[key])
	if raw == "" {
		return fallback, true
	}
	value, err := strconv.ParseInt(raw, 10, 32)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, response{Code: 400, Msg: "invalid parameter: " + key})
		return 0, false
	}
	return int32(value), true
}

func decodeHexParam(w http.ResponseWriter, values map[string]string, keys ...string) ([]byte, bool) {
	for _, key := range keys {
		raw := strings.TrimSpace(values[key])
		if raw == "" {
			continue
		}
		raw = strings.TrimPrefix(strings.TrimPrefix(raw, "0x"), "0X")
		data, err := hex.DecodeString(raw)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, response{Code: 400, Msg: "invalid hex parameter: " + key})
			return nil, false
		}
		return data, true
	}
	writeJSON(w, http.StatusBadRequest, response{Code: 400, Msg: "Lack of param " + keys[0]})
	return nil, false
}

func writeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, session.ErrSessionNotFound):
		writeJSON(w, http.StatusNotFound, response{Code: 404, Msg: "Uin is not registered."})
	case errors.Is(err, session.ErrMissingKey):
		writeJSON(w, http.StatusBadRequest, response{Code: 400, Msg: "First use must be submitted with android_id and guid."})
	case errors.Is(err, session.ErrInvalidVersion):
		writeJSON(w, http.StatusBadRequest, response{Code: 400, Msg: "Invalid version."})
	case errors.Is(err, context.DeadlineExceeded):
		writeJSON(w, http.StatusGatewayTimeout, response{Code: 504, Msg: "timeout"})
	default:
		writeJSON(w, http.StatusInternalServerError, response{Code: 500, Msg: err.Error()})
	}
}

func writeJSON(w http.ResponseWriter, status int, value response) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func getOrPost(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			writeJSON(w, http.StatusMethodNotAllowed, response{Code: http.StatusMethodNotAllowed, Msg: "method not allowed"})
			return
		}
		next(w, r)
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func bearerToken(value string) string {
	value = strings.TrimSpace(value)
	if len(value) < len("Bearer ") || !strings.EqualFold(value[:len("Bearer ")], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(value[len("Bearer "):])
}

func timeSeconds(seconds int) time.Duration {
	return time.Duration(seconds) * time.Second
}
