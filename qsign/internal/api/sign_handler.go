package api

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"qsign/internal/channel"
	"qsign/internal/exchange"
	"qsign/internal/jni"
	"qsign/internal/sign"
)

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
	version := s.effectiveVersion(values)
	if version == "" {
		writeJSON(w, http.StatusBadRequest, response{Code: 400, Msg: "Lack of param version"})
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
		writeRequestError(w, r, values, err)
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
			writeRequestError(w, r, values, err)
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
	if recorder, ok := w.(interface{ recordDetectionBit(string) }); ok {
		recorder.recordDetectionBit(bitVal)
	}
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

	type callbackResult struct {
		packet channel.SsoPacket
		resp   exchange.SSOResponse
		err    error
	}
	results := make([]callbackResult, len(ecdhPackets))
	var wg sync.WaitGroup
	handled := false
	for i, packet := range ecdhPackets {
		results[i].packet = packet
		body, err := hex.DecodeString(packet.DataHex)
		if err != nil {
			logSignf("[sign] callback decode failed cmd=%s callback=%d err=%v\n", packet.Cmd, packet.CallbackID, err)
			continue
		}
		wg.Add(1)
		go func(index int, packet channel.SsoPacket, body []byte) {
			defer wg.Done()
			resp, err := client.Send(ctx, packet.Cmd, body)
			results[index].resp = resp
			results[index].err = err
		}(i, packet, body)
	}
	wg.Wait()
	for _, result := range results {
		packet := result.packet
		if packet.Cmd == "" {
			continue
		}
		if result.err != nil {
			logSignf("[sign] callback send failed cmd=%s callback=%d err=%v\n", packet.Cmd, packet.CallbackID, result.err)
			continue
		}
		resp := result.resp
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
