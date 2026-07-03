package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"qsign/internal/env"
)

type clientIPContextKey struct{}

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
		GUID:      strings.ToLower(firstNonEmpty(values["guid"])),
		Qimei36:   strings.ToLower(firstNonEmpty(values["qimei36"])),
		ClientIP:  clientIPFromContext(ctx),
	}
	version := s.effectiveVersion(values)
	sess, err := s.FetchSession(ctx, input, version)
	if err != nil {
		if status, resp := errorResponse(err); status >= http.StatusInternalServerError || resp.Code >= 500 {
			fmt.Printf("[qsign] fetch session error status=%d code=%d uin=%s version=%s android_id=%s guid_set=%t qimei36_set=%t err=%v\n",
				status, resp.Code, values["uin"], version, input.AndroidID, input.GUID != "", input.Qimei36 != "", err)
		}
		writeError(w, err)
		return nil, input, false
	}
	return sess, input, true
}

func (s *Server) context(r *http.Request, values ...map[string]string) (context.Context, context.CancelFunc) {
	timeout := s.Timeout
	if len(values) > 0 {
		if parsed, ok := timeoutValue(values[0]); ok {
			timeout = parsed
		}
	}
	if timeout <= 0 {
		timeout = defaultTimeoutSeconds
	}
	ctx := context.WithValue(r.Context(), clientIPContextKey{}, s.clientIP(r))
	return context.WithTimeout(ctx, timeSeconds(timeout))
}

func clientIPFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	value, _ := ctx.Value(clientIPContextKey{}).(string)
	return value
}

func (s *Server) clientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if s != nil && s.Config != nil && s.Config.Server.TrustNginxIP {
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

func timeoutValue(values map[string]string) (int, bool) {
	if values == nil {
		return 0, false
	}
	raw := strings.TrimSpace(values["timeout"])
	if raw == "" {
		return 0, false
	}
	timeout, err := strconv.Atoi(raw)
	if err != nil || timeout <= 0 {
		return 0, false
	}
	return timeout, true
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

func (s *Server) quaForVersion(w http.ResponseWriter, values map[string]string, version string) (string, bool) {
	if qua := firstNonEmpty(values["qua"]); qua != "" {
		return qua, true
	}
	if s.Config == nil {
		return "", true
	}
	protocol, ok := s.Config.Protocol(version)
	if !ok {
		writeJSON(w, http.StatusBadRequest, response{Code: 400, Msg: "Invalid version."})
		return "", false
	}
	return protocol.Qua, true
}

func (s *Server) effectiveVersion(values map[string]string) string {
	version := firstNonEmpty(values["version"])
	if version != "" {
		return version
	}
	if s.Config != nil {
		return strings.TrimSpace(s.Config.InitVersion)
	}
	return ""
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

func int32Required(w http.ResponseWriter, values map[string]string, key string) (int32, bool) {
	raw := strings.TrimSpace(values[key])
	if raw == "" {
		writeJSON(w, http.StatusBadRequest, response{Code: 400, Msg: "Lack of param " + key})
		return 0, false
	}
	value, err := strconv.ParseInt(raw, 10, 32)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, response{Code: 400, Msg: "invalid parameter: " + key})
		return 0, false
	}
	return int32(value), true
}

func intParam(w http.ResponseWriter, values map[string]string, key string, fallback int) (int, bool) {
	raw := strings.TrimSpace(values[key])
	if raw == "" {
		return fallback, true
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, response{Code: 400, Msg: "invalid parameter: " + key})
		return 0, false
	}
	return value, true
}

func requiredString(w http.ResponseWriter, values map[string]string, key string) (string, bool) {
	value := strings.TrimSpace(values[key])
	if value == "" {
		writeJSON(w, http.StatusBadRequest, response{Code: 400, Msg: "Lack of param " + key})
		return "", false
	}
	return value, true
}

func requiredValue(w http.ResponseWriter, values map[string]string, key string) (string, bool) {
	value, ok := values[key]
	if !ok {
		writeJSON(w, http.StatusBadRequest, response{Code: 400, Msg: "Lack of param " + key})
		return "", false
	}
	return strings.TrimSpace(value), true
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
