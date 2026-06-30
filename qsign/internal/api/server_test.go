package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"qsign/internal/env"
	"qsign/internal/qq"
	"qsign/internal/session"
	"qsign/internal/sign"
)

type fakeSession struct {
	signReq   sign.Request
	energyReq qq.EnergyRequest
}

func (f *fakeSession) Sign(_ context.Context, req sign.Request) (*sign.Result, error) {
	f.signReq = req
	return &sign.Result{
		Sign:  []byte{0x01, 0x02},
		Extra: []byte{0x03},
		Token: []byte{0x04, 0x05},
	}, nil
}

func (f *fakeSession) Energy(_ context.Context, req qq.EnergyRequest) ([]byte, error) {
	f.energyReq = req
	return []byte{0xca, 0xfe}, nil
}

func (f *fakeSession) GetEst(context.Context) ([]byte, error) {
	return []byte{0x0e, 0x57}, nil
}

func (f *fakeSession) GetXwDebugID(context.Context, string) ([]byte, error) {
	return []byte{0x0d, 0xeb, 0x09}, nil
}

func (f *fakeSession) ByteData(context.Context, qq.ByteDataRequest) ([]byte, error) {
	return []byte{0xbd}, nil
}

func TestSignAcceptsJSONAndFetchesSession(t *testing.T) {
	fake := &fakeSession{}
	var gotEnv env.Data
	var gotVersion string
	server := New(func(_ context.Context, envData env.Data, version string) (Session, error) {
		gotEnv = envData
		gotVersion = version
		return fake, nil
	})

	body := `{"uin":10086,"android_id":"android-a","guid":"guid-a","version":"9.1.16","cmd":"wtlogin.login","buffer":"0a0b","seq":4096,"signUin":"1911085102"}`
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sign", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	var out response
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Code != 0 {
		t.Fatalf("response = %+v", out)
	}
	data := out.Data.(map[string]any)
	if data["sign"] != "0102" || data["extra"] != "03" || data["token"] != "0405" {
		t.Fatalf("data = %+v", data)
	}
	if gotEnv.UIN != 10086 || gotEnv.AndroidID != "android-a" || gotEnv.GUID != "guid-a" || gotVersion != "9.1.16" {
		t.Fatalf("env=%+v version=%q", gotEnv, gotVersion)
	}
	if fake.signReq.Cmd != "wtlogin.login" || fake.signReq.Seq != 4096 || fake.signReq.UIN != "1911085102" || !bytes.Equal(fake.signReq.Buffer, []byte{0x0a, 0x0b}) {
		t.Fatalf("sign request = %+v buffer=%x", fake.signReq, fake.signReq.Buffer)
	}
}

func TestEnergyAcceptsFormBody(t *testing.T) {
	fake := &fakeSession{}
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return fake, nil
	})

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/energy", strings.NewReader("uin=10086&androidId=a&guid=g&data=hello&salt=0a0b"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
	}
	if fake.energyReq.Data != "hello" || !bytes.Equal(fake.energyReq.Salt, []byte{0x0a, 0x0b}) {
		t.Fatalf("energy request = %+v salt=%x", fake.energyReq, fake.energyReq.Salt)
	}
	if !strings.Contains(resp.Body.String(), `"hex":"cafe"`) {
		t.Fatalf("body = %s", resp.Body.String())
	}
}

func TestMissingAutoRegisterKeysMapToBadRequest(t *testing.T) {
	server := New(func(context.Context, env.Data, string) (Session, error) {
		return nil, session.ErrMissingKey
	})
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/sign?uin=10086&buffer=0a", nil)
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
	req := httptest.NewRequest(http.MethodGet, "/sign?uin=10086&buffer=zz", nil)
	server.Handler().ServeHTTP(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s", resp.Code, resp.Body.String())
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
