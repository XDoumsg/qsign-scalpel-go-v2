package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"

	"qsign/internal/session"
)

type response struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data any    `json:"data,omitempty"`
}

func writeBytesResult(w http.ResponseWriter, data []byte) {
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: "success", Data: hex.EncodeToString(data)})
}

func writeError(w http.ResponseWriter, err error) {
	status, resp := errorResponse(err)
	writeJSON(w, status, resp)
}

func writeRequestError(w http.ResponseWriter, r *http.Request, values map[string]string, err error) {
	status, resp := errorResponse(err)
	if status >= http.StatusInternalServerError || resp.Code >= 500 {
		log.Printf("[qsign] request error route=%s method=%s status=%d code=%d uin=%s version=%s cmd=%s data=%s err=%v",
			requestPath(r), requestMethod(r), status, resp.Code,
			strings.TrimSpace(values["uin"]),
			strings.TrimSpace(values["version"]),
			strings.TrimSpace(values["cmd"]),
			strings.TrimSpace(values["data"]),
			err,
		)
	}
	writeJSON(w, status, resp)
}

func errorResponse(err error) (int, response) {
	switch {
	case strings.Contains(strings.ToLower(err.Error()), "session limit reached"):
		return http.StatusTooManyRequests, response{Code: 429, Msg: err.Error()}
	case errors.Is(err, session.ErrSessionNotFound):
		return http.StatusNotFound, response{Code: 404, Msg: "Uin is not registered."}
	case errors.Is(err, session.ErrMissingKey):
		return http.StatusBadRequest, response{Code: 400, Msg: "First use must be submitted with android_id and guid."}
	case errors.Is(err, session.ErrInvalidVersion):
		return http.StatusBadRequest, response{Code: 400, Msg: "Invalid version."}
	case errors.Is(err, context.DeadlineExceeded):
		return http.StatusGatewayTimeout, response{Code: 504, Msg: "timeout"}
	default:
		return http.StatusInternalServerError, response{Code: 500, Msg: err.Error()}
	}
}

func requestPath(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	return r.URL.Path
}

func requestMethod(r *http.Request) string {
	if r == nil {
		return ""
	}
	return r.Method
}

func writeJSON(w http.ResponseWriter, status int, value response) {
	if recorder, ok := w.(interface{ recordBusinessCode(int) }); ok {
		recorder.recordBusinessCode(value.Code)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
