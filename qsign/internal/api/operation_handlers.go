package api

import (
	"net/http"

	"qsign/internal/qq"
)

func (s *Server) handleEnergy(w http.ResponseWriter, r *http.Request) {
	values, ok := s.valuesOrError(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, values) {
		return
	}
	ctx, cancel := s.context(r, values)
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
		Data: firstNonEmpty(values["data"], values["cmd"]),
		Salt: salt,
	})
	if err != nil {
		writeRequestError(w, r, values, err)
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
	ctx, cancel := s.context(r, values)
	defer cancel()
	sess, _, ok := s.fetchSession(w, ctx, values)
	if !ok {
		return
	}
	result, err := sess.GetEst(ctx)
	if err != nil {
		writeRequestError(w, r, values, err)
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
	ctx, cancel := s.context(r, values)
	defer cancel()
	sess, _, ok := s.fetchSession(w, ctx, values)
	if !ok {
		return
	}
	if r.URL.Path == "/get_tlv553" {
		if _, ok := requiredString(w, values, "data"); !ok {
			return
		}
	}
	result, err := sess.GetXwDebugID(ctx, values["uin"])
	if err != nil {
		writeRequestError(w, r, values, err)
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
	ctx, cancel := s.context(r, values)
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
		UIN:  values["uin"],
		Data: firstNonEmpty(values["data"], values["cmd"]),
		Salt: salt,
		GUID: firstNonEmpty(values["guid"], input.GUID),
	})
	if err != nil {
		writeRequestError(w, r, values, err)
		return
	}
	writeBytesResult(w, result)
}

func (s *Server) handleCmdWhiteList(w http.ResponseWriter, r *http.Request) {
	values, ok := s.valuesOrError(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, values) {
		return
	}
	ctx, cancel := s.context(r, values)
	defer cancel()
	sess, _, ok := s.fetchSession(w, ctx, values)
	if !ok {
		return
	}
	result, err := sess.CmdWhiteList(ctx)
	if err != nil {
		writeRequestError(w, r, values, err)
		return
	}
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: "success", Data: result})
}
