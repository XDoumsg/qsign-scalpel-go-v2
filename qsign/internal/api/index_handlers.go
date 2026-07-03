package api

import (
	"net/http"
	"strings"

	"qsign/internal/config"
	"qsign/internal/env"
)

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	values, ok := s.valuesOrError(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, values) {
		return
	}
	if s.Config == nil {
		writeJSON(w, http.StatusInternalServerError, response{Code: 500, Msg: "config is not configured"})
		return
	}
	protocols := make([]config.Protocol, len(s.Config.Protocols))
	copy(protocols, s.Config.Protocols)
	if s.Sessions != nil {
		for i := range protocols {
			if count, err := s.Sessions.WorkerCount(protocols[i].Version); err == nil {
				protocols[i].Count = count
			}
		}
	}
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: "success", Data: map[string]any{
		"version":  "qsign-server",
		"protocol": protocols,
		"counter":  0,
	}})
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: "ok"})
}

func (s *Server) handleSessionStatus(w http.ResponseWriter, r *http.Request) {
	values, ok := s.valuesOrError(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, values) {
		return
	}
	provider, ok := s.Sessions.(SessionStatusProvider)
	if !ok || provider == nil {
		writeJSON(w, http.StatusInternalServerError, response{Code: 500, Msg: "session status is not supported"})
		return
	}
	data := map[string]any{
		"session": provider.Status(),
	}
	if s.Stats != nil && s.Stats.Enabled() {
		data["request_total"] = s.Stats.RequestTotal()
	}
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: "success", Data: data})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	values, ok := s.valuesOrError(w, r)
	if !ok {
		return
	}
	if s.Config == nil {
		writeJSON(w, http.StatusInternalServerError, response{Code: 500, Msg: "config is not configured"})
		return
	}
	if s.Sessions == nil {
		writeJSON(w, http.StatusInternalServerError, response{Code: 500, Msg: "session manager is not configured"})
		return
	}
	uin, ok := int64Required(w, values, "uin")
	if !ok {
		return
	}
	androidID, ok := requiredString(w, values, "android_id")
	if !ok {
		return
	}
	guid, ok := requiredString(w, values, "guid")
	if !ok {
		return
	}
	qimei36, ok := requiredValue(w, values, "qimei36")
	if !ok {
		return
	}
	key, ok := requiredString(w, values, "key")
	if !ok {
		return
	}
	if key != s.Config.Key {
		writeJSON(w, http.StatusForbidden, response{Code: 403, Msg: "Wrong API key."})
		return
	}
	version, ok := requiredString(w, values, "version")
	if !ok {
		return
	}
	protocol, ok := s.Config.Protocol(version)
	if !ok {
		writeJSON(w, http.StatusBadRequest, response{Code: 400, Msg: "Invalid version."})
		return
	}
	registered := s.Sessions.Contains(uin)
	ctx, cancel := s.context(r, values)
	defer cancel()
	_, err := s.Sessions.Register(ctx, env.Data{
		UIN:       uin,
		AndroidID: androidID,
		GUID:      strings.ToLower(guid),
		Qimei36:   strings.ToLower(qimei36),
		Protocol:  protocol,
	}, version)
	if err != nil {
		writeError(w, err)
		return
	}
	msg := "Instance loaded successfully."
	if registered {
		msg = "The QQ has already loaded an instance, so this time it is deleting the existing instance and creating a new one."
	}
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: msg, Data: ""})
}

func (s *Server) handleAddWorker(w http.ResponseWriter, r *http.Request) {
	values, ok := s.valuesOrError(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, values) {
		return
	}
	if s.Sessions == nil {
		writeJSON(w, http.StatusInternalServerError, response{Code: 500, Msg: "session manager is not configured"})
		return
	}
	version, ok := requiredString(w, values, "version")
	if !ok {
		return
	}
	count, ok := intParam(w, values, "count", 0)
	if !ok {
		return
	}
	if count < 1 {
		writeJSON(w, http.StatusBadRequest, response{Code: 400, Msg: "invalid parameter: count"})
		return
	}
	ctx, cancel := s.context(r, values)
	defer cancel()
	total, err := s.Sessions.AddWorker(ctx, version, count)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: "success", Data: total})
}

func (s *Server) handleInit(w http.ResponseWriter, r *http.Request) {
	values, ok := s.valuesOrError(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, values) {
		return
	}
	if s.Sessions == nil {
		writeJSON(w, http.StatusInternalServerError, response{Code: 500, Msg: "session manager is not configured"})
		return
	}
	version, ok := requiredString(w, values, "version")
	if !ok {
		return
	}
	ctx, cancel := s.context(r, values)
	defer cancel()
	count, err := s.Sessions.Init(ctx, version)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: "success", Data: count})
}
