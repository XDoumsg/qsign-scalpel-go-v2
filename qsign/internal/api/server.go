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
	"os"
	"strconv"
	"strings"
	"time"

	"qsign/internal/channel"
	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/exchange"
	"qsign/internal/jni"
	"qsign/internal/qq"
	"qsign/internal/session"
	"qsign/internal/sign"
)

const defaultTimeoutSeconds = 70

type Session interface {
	Sign(context.Context, sign.Request) (*sign.Result, error)
	Energy(context.Context, qq.EnergyRequest) ([]byte, error)
	GetEst(context.Context) ([]byte, error)
	GetXwDebugID(context.Context, string) ([]byte, error)
	ByteData(context.Context, qq.ByteDataRequest) ([]byte, error)
	CmdWhiteList(context.Context) ([]string, error)
}

type SessionFetcher interface {
	Fetch(context.Context, env.Data, string) (Session, error)
}

type SessionController interface {
	AddWorker(context.Context, string, int) (int, error)
	Init(context.Context, string) (int, error)
	Register(context.Context, env.Data, string) (*session.Session, error)
	Contains(int64) bool
	WorkerCount(string) (int, error)
}

type FetchFunc func(context.Context, env.Data, string) (Session, error)

func (f FetchFunc) Fetch(ctx context.Context, envData env.Data, version string) (Session, error) {
	return f(ctx, envData, version)
}

type Server struct {
	FetchSession   FetchFunc
	Sessions       SessionController
	Config         *config.Config
	Timeout        int
	APIKey         string
	ExchangeClient func(Session, exchange.ClientOptions) packetSender
	signSemaphore  chan struct{}
}

type response struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data any    `json:"data,omitempty"`
}

type signResponse struct {
	Sign            string           `json:"sign"`
	Extra           string           `json:"extra"`
	Token           string           `json:"token"`
	O3DID           string           `json:"o3did"`
	RequestCallback []callbackPacket `json:"requestCallback"`
	Bit             string           `json:"bit"`
	Version         string           `json:"version"`
	Timing          timingResponse   `json:"timing"`
}

type callbackPacket struct {
	Cmd        string `json:"cmd"`
	Body       string `json:"body"`
	CallbackID int64  `json:"callback_id"`
}

type timingResponse struct {
	TotalMS     int64 `json:"total_ms"`
	FetchMS     int64 `json:"fetch_ms"`
	SignMS      int64 `json:"sign_ms"`
	CallbackMS  int64 `json:"callback_ms"`
	ResignMS    int64 `json:"resign_ms"`
	PackMS      int64 `json:"pack_ms"`
	CallbackNum int   `json:"callback_count"`
}

func elapsedMS(start time.Time) int64 {
	return time.Since(start).Milliseconds()
}

func New(fetch FetchFunc) *Server {
	return &Server{FetchSession: fetch, Timeout: defaultTimeoutSeconds}
}

func (s *Server) ensureSignSemaphore() {
	if s == nil {
		return
	}
	limit := 8
	if s.Config != nil && s.Config.SignConcurrencyLimit > 0 {
		limit = s.Config.SignConcurrencyLimit
	}
	if s.signSemaphore == nil {
		s.signSemaphore = make(chan struct{}, limit)
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", getOrPost(s.handleIndex))
	mux.HandleFunc("/register", getOrPost(s.handleRegister))
	mux.HandleFunc("/sign", getOrPost(s.handleSign))
	mux.HandleFunc("/energy", getOrPost(s.handleEnergy))
	mux.HandleFunc("/custom_energy", getOrPost(s.handleEnergy))
	mux.HandleFunc("/est", getOrPost(s.handleEst))
	mux.HandleFunc("/xwdebug", getOrPost(s.handleXwDebug))
	mux.HandleFunc("/get_tlv553", getOrPost(s.handleXwDebug))
	mux.HandleFunc("/bytedata", getOrPost(s.handleByteData))
	mux.HandleFunc("/get_byte", getOrPost(s.handleByteData))
	mux.HandleFunc("/get_cmd_whitelist", getOrPost(s.handleCmdWhiteList))
	mux.HandleFunc("/add_worker", getOrPost(s.handleAddWorker))
	mux.HandleFunc("/init", getOrPost(s.handleInit))
	mux.HandleFunc("/health", getOrPost(s.handleHealth))
	return mux
}

func (s *Server) handleIndex(w http.ResponseWriter, _ *http.Request) {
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
		"version":  "qsign-web",
		"protocol": protocols,
		"counter":  0,
	}})
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: "ok"})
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

func (s *Server) handleSign(w http.ResponseWriter, r *http.Request) {
	s.ensureSignSemaphore()
	select {
	case s.signSemaphore <- struct{}{}:
		defer func() { <-s.signSemaphore }()
	default:
		writeJSON(w, http.StatusTooManyRequests, response{Code: 429, Msg: "sign concurrency limit reached"})
		return
	}
	started := time.Now()
	values, ok := s.valuesOrError(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, values) {
		return
	}
	ctx, cancel := s.context(r, values)
	defer cancel()
	fetchStarted := time.Now()
	sess, input, ok := s.fetchSession(w, ctx, values)
	if !ok {
		return
	}
	fetchMS := elapsedMS(fetchStarted)
	version, ok := requiredString(w, values, "version")
	if !ok {
		return
	}
	cmd, ok := requiredString(w, values, "cmd")
	if !ok {
		return
	}
	buffer, ok := decodeHexParam(w, values, "buffer")
	if !ok {
		return
	}
	seq, ok := int32Required(w, values, "seq")
	if !ok {
		return
	}
	qua, ok := s.quaForVersion(w, values, version)
	if !ok {
		return
	}
	signUIN := values["uin"]
	logSignf("[sign] req version=%s cmd=%s uin=%s seq=%d bufferLen=%d\n",
		version, cmd, signUIN, seq, len(buffer))
	req := sign.Request{
		Qua:    qua,
		Cmd:    cmd,
		Buffer: buffer,
		Seq:    seq,
		UIN:    signUIN,
	}
	signStarted := time.Now()
	result, err := sess.Sign(ctx, req)
	if err != nil {
		writeError(w, err)
		return
	}
	signMS := elapsedMS(signStarted)
	packets := s.sessionPackets(sess)
	callbackMS := int64(0)
	resignMS := int64(0)
	callbackCount := countECDHCallbackPackets(packets)
	callbackStarted := time.Now()
	if callbackCount > 0 && s.processCallbackPackets(ctx, sess, packets) {
		callbackMS = elapsedMS(callbackStarted)
		packets = removeECDHCallbackPackets(packets)
		resignStarted := time.Now()
		result, err = sess.Sign(ctx, req)
		if err != nil {
			writeError(w, err)
			return
		}
		resignMS = elapsedMS(resignStarted)
		if updater, ok := sess.(interface{ SetPackets([]channel.SsoPacket) }); ok {
			updater.SetPackets(packets)
		}
	}
	_ = input
	packStarted := time.Now()
	bitVal, bitSource := bitFromSessionWithSource(sess)
	logSignf("[sign] post packets=%d detection=%s bitValLen=%d bitSource=%s tokenLen=%d\n",
		len(packets), detectionState(sess), len(bitVal), bitSource, len(result.Token))
	packMS := elapsedMS(packStarted)
	data := signResponse{
		Sign:            hex.EncodeToString(result.Sign),
		Extra:           hex.EncodeToString(result.Extra),
		Token:           hex.EncodeToString(result.Token),
		O3DID:           string(result.Token),
		RequestCallback: packetsToCallback(packets),
		Bit:             bitVal,
		Version:         version,
		Timing: timingResponse{
			TotalMS:     elapsedMS(started),
			FetchMS:     fetchMS,
			SignMS:      signMS,
			CallbackMS:  callbackMS,
			ResignMS:    resignMS,
			PackMS:      packMS,
			CallbackNum: callbackCount,
		},
	}
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: "success", Data: data})
}

type packetSender interface {
	Send(context.Context, string, []byte) (exchange.SSOResponse, error)
	Disconnect() error
}

func (s *Server) processCallbackPackets(ctx context.Context, sess Session, packets []channel.SsoPacket) bool {
	if len(packets) == 0 {
		return false
	}
	ecdhPackets := filterECDHCallbackPackets(packets)
	if len(ecdhPackets) == 0 {
		return false
	}
	receiver, ok := sess.(interface {
		OnNativeReceive(context.Context, string, []byte, int64) error
	})
	if !ok {
		return false
	}
	client := s.newExchangeClient(sess)
	if client == nil {
		return false
	}
	defer client.Disconnect()
	if updater, ok := sess.(interface{ SetPackets([]channel.SsoPacket) }); ok {
		updater.SetPackets(removeECDHCallbackPackets(packets))
	}

	handled := false
	for _, packet := range ecdhPackets {
		body, err := hex.DecodeString(packet.DataHex)
		if err != nil {
			logSignf("[sign] callback decode failed cmd=%s callback=%d err=%v\n", packet.Cmd, packet.CallbackID, err)
			continue
		}
		resp, err := client.Send(ctx, packet.Cmd, body)
		if err != nil {
			logSignf("[sign] callback send failed cmd=%s callback=%d err=%v\n", packet.Cmd, packet.CallbackID, err)
			continue
		}
		logSignf("[sign] callback resp cmd=%s seq=%d ret=%d responseLen=%d callback=%d\n",
			resp.Command, resp.Sequence, resp.RetCode, len(resp.Response), packet.CallbackID)
		if os.Getenv("QSIGN_LOG_CALLBACK_HEX") == "1" {
			fmt.Printf("[sign] callback responseHex=%s\n", hex.EncodeToString(resp.Response))
		}
		if err := receiver.OnNativeReceive(ctx, resp.Command, resp.Response, packet.CallbackID); err != nil {
			logSignf("[sign] callback native receive failed cmd=%s callback=%d err=%v\n", resp.Command, packet.CallbackID, err)
			continue
		}
		handled = true
	}
	return handled
}

func (s *Server) newExchangeClient(sess Session) packetSender {
	opts := exchange.ClientOptions{}
	if s.ExchangeClient != nil {
		return s.ExchangeClient(sess, opts)
	}
	provider, ok := sess.(interface {
		ExchangeClient(exchange.ClientOptions) *exchange.Client
	})
	if !ok {
		return nil
	}
	return provider.ExchangeClient(opts)
}

func isECDHCallbackCommand(cmd string) bool {
	return cmd == "trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Establish" ||
		cmd == "trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey"
}

func countECDHCallbackPackets(packets []channel.SsoPacket) int {
	count := 0
	for _, packet := range packets {
		if isECDHCallbackCommand(packet.Cmd) {
			count++
		}
	}
	return count
}

func filterECDHCallbackPackets(packets []channel.SsoPacket) []channel.SsoPacket {
	out := make([]channel.SsoPacket, 0, len(packets))
	for _, packet := range packets {
		if isECDHCallbackCommand(packet.Cmd) {
			out = append(out, packet)
		}
	}
	return out
}

func removeECDHCallbackPackets(packets []channel.SsoPacket) []channel.SsoPacket {
	out := make([]channel.SsoPacket, 0, len(packets))
	for _, packet := range packets {
		if !isECDHCallbackCommand(packet.Cmd) {
			out = append(out, packet)
		}
	}
	return out
}

func (s *Server) sessionPackets(sess Session) []channel.SsoPacket {
	if sess == nil {
		return nil
	}
	if provider, ok := sess.(interface{ Packets() []channel.SsoPacket }); ok {
		return provider.Packets()
	}
	return nil
}

func bitFromSession(sess Session) string {
	bit, _ := bitFromSessionWithSource(sess)
	return bit
}

func bitFromSessionWithSource(sess Session) (string, string) {
	if sess == nil {
		return "", "session=nil"
	}
	if provider, ok := sess.(interface{ GlobalValue(string) (any, bool) }); ok {
		value, ok := provider.GlobalValue("Detection")
		if !ok {
			return "", "Detection.missing"
		}
		detection, ok := value.(*jni.DetectionResult)
		if !ok || detection == nil {
			return "", "Detection.invalid"
		}
		if detection.BitVal != "" {
			return detection.BitVal, "Detection.BitVal"
		}
		if detection.MaskVal != "" {
			return detection.MaskVal, "Detection.MaskVal"
		}
		return "", "Detection.empty"
	}
	if provider, ok := sess.(interface{ Globals() map[string]any }); ok {
		if globals := provider.Globals(); globals != nil {
			if detection, ok := globals["Detection"].(*jni.DetectionResult); ok && detection != nil {
				if detection.BitVal != "" {
					return detection.BitVal, "Detection.BitVal"
				}
				if detection.MaskVal != "" {
					return detection.MaskVal, "Detection.MaskVal"
				}
				return "", "Detection.empty"
			}
			return "", "Detection.missing"
		}
	}
	return "", "Globals.unavailable"
}

func detectionState(sess Session) string {
	if sess == nil {
		return "session=nil"
	}
	if provider, ok := sess.(interface{ Globals() map[string]any }); ok {
		if globals := provider.Globals(); globals != nil {
			if detection, ok := globals["Detection"].(*jni.DetectionResult); ok && detection != nil {
				return fmt.Sprintf("present source=%v maskLen=%d bitLen=%d", globals["Detection.source"], len(detection.MaskVal), len(detection.BitVal))
			}
			return "missing"
		}
	}
	return "unavailable"
}

func logSignf(format string, args ...any) {
	if os.Getenv("QSIGN_LOG_SIGN") == "1" {
		fmt.Printf(format, args...)
	}
}

func packetsToCallback(packets []channel.SsoPacket) []callbackPacket {
	if len(packets) == 0 {
		return nil
	}
	out := make([]callbackPacket, 0, len(packets))
	for _, packet := range packets {
		out = append(out, callbackPacket{
			Cmd:        packet.Cmd,
			Body:       packet.DataHex,
			CallbackID: packet.CallbackID,
		})
	}
	return out
}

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
	ctx, cancel := s.context(r, values)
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
		writeError(w, err)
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
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: "success", Data: result})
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
		GUID:      strings.ToLower(firstNonEmpty(values["guid"])),
		Qimei36:   strings.ToLower(firstNonEmpty(values["qimei36"])),
	}
	version := firstNonEmpty(values["version"])
	sess, err := s.FetchSession(ctx, input, version)
	if err != nil {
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
	return context.WithTimeout(r.Context(), timeSeconds(timeout))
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

func writeBytesResult(w http.ResponseWriter, data []byte) {
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: "success", Data: hex.EncodeToString(data)})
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
