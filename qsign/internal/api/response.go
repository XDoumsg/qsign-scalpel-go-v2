package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	switch {
	case strings.Contains(strings.ToLower(err.Error()), "session limit reached"):
		writeJSON(w, http.StatusTooManyRequests, response{Code: 429, Msg: err.Error()})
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
	if recorder, ok := w.(interface{ recordBusinessCode(int) }); ok {
		recorder.recordBusinessCode(value.Code)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
