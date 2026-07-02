package api

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"qsign/internal/channel"
	"qsign/internal/env"
	"qsign/internal/exchange"
	"qsign/internal/session"
	"qsign/internal/sign"
	"strings"
	"testing"
	"time"
)

func TestRequestTimeoutParamOverridesServerDefault(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	server.Timeout = 1
	values := map[string]string{"timeout": "60"}
	ctx, cancel := server.context(httptest.NewRequest(http.MethodGet, "/sign?timeout=60", nil), values)
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("missing deadline")
	}
	remaining := time.Until(deadline)
	if remaining < 55*time.Second {
		t.Fatalf("deadline remaining = %s, want timeout query override near 60s", remaining)
	}
}

func (f *callbackSession) Sign(ctx context.Context, req sign.Request) (*sign.Result, error) {
	f.signCalls++
	if f.signCalls == 1 {
		f.packets = []channel.SsoPacket{
			{Cmd: "trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey", DataHex: "0a0b", CallbackID: 42},
			{Cmd: "wtlogin.login", DataHex: "ff", CallbackID: 99},
		}
		return &sign.Result{Sign: []byte{0x01}, Extra: []byte{0x02}, Token: []byte{0x03}}, nil
	}
	f.packets = []channel.SsoPacket{
		{Cmd: "trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Establish", DataHex: "0c0d", CallbackID: 43},
		{Cmd: "wtlogin.login", DataHex: "ee", CallbackID: 100},
	}
	return &sign.Result{Sign: []byte{0xaa}, Extra: []byte{0xbb}, Token: []byte{0xcc}}, nil
}

func (f *callbackSession) Packets() []channel.SsoPacket {
	out := make([]channel.SsoPacket, len(f.packets))
	copy(out, f.packets)
	return out
}

func (f *callbackSession) ClearPackets() {
	f.clearCalls++
	f.packets = nil
}

func (f *callbackSession) SetPackets(packets []channel.SsoPacket) {
	f.setCalls++
	f.packets = append([]channel.SsoPacket(nil), packets...)
}

func (f *callbackSession) OnNativeReceive(_ context.Context, cmd string, data []byte, callbackID int64) error {
	f.nativeCmd = cmd
	f.nativeData = data
	f.nativeCallback = callbackID
	return nil
}

func (f *fakePacketSender) Send(_ context.Context, command string, payload []byte) (exchange.SSOResponse, error) {
	f.sentCmd = command
	f.sentBody = append([]byte(nil), payload...)
	return exchange.SSOResponse{
		RetCode:  0,
		Command:  command,
		Response: []byte{0xca, 0xfe},
		Sequence: 0x10000,
	}, nil
}

func (f *fakePacketSender) Disconnect() error {
	f.closed = true
	return nil
}

func TestSignProcessesECDHCallbackAndResigns(t *testing.T) {
	fake := &callbackSession{}
	sender := &fakePacketSender{}
	server := New(func(_ context.Context, _ env.Data, _ string) (Session, error) {
		return fake, nil
	})
	server.ExchangeClient = func(Session, exchange.ClientOptions) packetSender {
		return sender
	}

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sign", strings.NewReader(`{"uin":10086,"version":"9.1.55","cmd":"wtlogin.login","seq":1,"buffer":"0a0b"}`))
	req.Header.Set("Content-Type", "application/json")
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	if fake.signCalls != 2 {
		t.Fatalf("sign calls = %d", fake.signCalls)
	}
	if fake.clearCalls != 0 {
		t.Fatalf("clear calls = %d", fake.clearCalls)
	}
	if fake.setCalls != 2 {
		t.Fatalf("set calls = %d", fake.setCalls)
	}
	if sender.sentCmd != "trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey" || !bytes.Equal(sender.sentBody, []byte{0x0a, 0x0b}) {
		t.Fatalf("sent callback cmd=%s body=%x", sender.sentCmd, sender.sentBody)
	}
	if !sender.closed {
		t.Fatal("exchange sender was not disconnected")
	}
	if fake.nativeCmd != sender.sentCmd || !bytes.Equal(fake.nativeData, []byte{0xca, 0xfe}) || fake.nativeCallback != 42 {
		t.Fatalf("native receive cmd=%s data=%x callback=%d", fake.nativeCmd, fake.nativeData, fake.nativeCallback)
	}
	if !strings.Contains(resp.Body.String(), `"cmd":"wtlogin.login"`) {
		t.Fatalf("non-ECDH callback should be preserved after resign, body=%s", resp.Body.String())
	}
	if strings.Contains(resp.Body.String(), `"cmd":"trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey"`) {
		t.Fatalf("ECDH callback should be consumed after resign, body=%s", resp.Body.String())
	}
	if strings.Contains(resp.Body.String(), `"cmd":"trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Establish"`) {
		t.Fatalf("ECDH callback created during resign should not be returned, body=%s", resp.Body.String())
	}
	if strings.Contains(resp.Body.String(), `"callback_id":100`) || strings.Contains(resp.Body.String(), `"body":"ee"`) {
		t.Fatalf("callbacks created during resign should not be returned, body=%s", resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), `"sign":"aa"`) {
		t.Fatalf("expected resigned result, body=%s", resp.Body.String())
	}
}

func TestEnergyAcceptsFormBody(t *testing.T) {
	fake := &fakeSession{}
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return fake, nil
	})

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/custom_energy", strings.NewReader("uin=10086&androidId=a&guid=g&data=hello&salt=0a0b"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	if fake.energyReq.Data != "hello" || !bytes.Equal(fake.energyReq.Salt, []byte{0x0a, 0x0b}) {
		t.Fatalf("energy request = %+v salt=%x", fake.energyReq, fake.energyReq.Salt)
	}
	if !strings.Contains(resp.Body.String(), `"data":"cafe"`) {
		t.Fatalf("body = %s", resp.Body.String())
	}
}

func TestByteRoutesReturnHexString(t *testing.T) {
	fake := &fakeSession{}
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return fake, nil
	})

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/get_byte?uin=10086&android_id=a&guid=g&data=810_d&salt=0a0b", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), `"data":"bd"`) {
		t.Fatalf("get_byte status=%d body=%s", resp.Code, resp.Body.String())
	}
	if fake.byteReq.UIN != "10086" || fake.byteReq.Data != "810_d" || fake.byteReq.GUID != "g" || !bytes.Equal(fake.byteReq.Salt, []byte{0x0a, 0x0b}) {
		t.Fatalf("byte req = %+v salt=%x", fake.byteReq, fake.byteReq.Salt)
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/get_tlv553?uin=10086&android_id=a&guid=g&data=abc", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), `"data":"0deb09"`) {
		t.Fatalf("get_tlv553 status=%d body=%s", resp.Code, resp.Body.String())
	}
	if fake.xwUIN != "10086" {
		t.Fatalf("xw uin = %s", fake.xwUIN)
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/get_cmd_whitelist?uin=10086&android_id=a&guid=g", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), `"wtlogin.login"`) {
		t.Fatalf("whitelist status=%d body=%s", resp.Code, resp.Body.String())
	}
}

func TestMissingAutoRegisterKeysMapToBadRequest(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return nil, session.ErrMissingKey
	})
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/sign?uin=10086&version=9.1.55&cmd=wtlogin.login&seq=1&buffer=0a", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), "First use must be submitted") {
		t.Fatalf("body = %s", resp.Body.String())
	}
}

func TestUnregisteredSessionMapsToNotFound(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return nil, session.ErrSessionNotFound
	})
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/est?uin=10086", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusNotFound {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
}

func TestInvalidVersionMapsToBadRequest(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return nil, session.ErrInvalidVersion
	})
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/est?uin=10086&version=missing", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), "Invalid version.") {
		t.Fatalf("body = %s", resp.Body.String())
	}
}

func TestMissingParameterUsesKotlinMessage(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/est", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), "Lack of param uin") {
		t.Fatalf("body = %s", resp.Body.String())
	}
}

func TestInvalidHexReturnsBadRequest(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/sign?uin=10086&version=9.1.55&cmd=wtlogin.login&seq=1&buffer=zz", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
}

func TestSignRequiresCmdAndSeq(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/sign?uin=10086&version=9.1.55&seq=1&buffer=0a", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusBadRequest || !strings.Contains(resp.Body.String(), "Lack of param cmd") {
		t.Fatalf("missing cmd status=%d body=%s", resp.Code, resp.Body.String())
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/sign?uin=10086&version=9.1.55&cmd=wtlogin.login&buffer=0a", nil)
	server.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusBadRequest || !strings.Contains(resp.Body.String(), "Lack of param seq") {
		t.Fatalf("missing seq status=%d body=%s", resp.Code, resp.Body.String())
	}
}

func TestAPIKeyRejectsBusinessRoutes(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	server.APIKey = "secret"

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/est?uin=10086&key=wrong", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusForbidden {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), "Wrong API key.") {
		t.Fatalf("body = %s", resp.Body.String())
	}
}

func TestAPIKeyAcceptsBearerHeader(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})
	server.APIKey = "secret"

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/est?uin=10086", nil)
	req.Header.Set("Authorization", "Bearer secret")
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
}

func TestHealthDoesNotRequireAPIKey(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return nil, errors.New("should not fetch")
	})
	server.APIKey = "secret"

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
}

func TestBusinessRoutesOnlyAllowGetOrPost(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return &fakeSession{}, nil
	})

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/est?uin=10086", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	if resp.Header().Get("Allow") != "GET, POST" {
		t.Fatalf("allow = %q", resp.Header().Get("Allow"))
	}
}

func TestHandlerReportsInternalErrors(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return nil, errors.New("boom")
	})
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/est?uin=10086", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
}
