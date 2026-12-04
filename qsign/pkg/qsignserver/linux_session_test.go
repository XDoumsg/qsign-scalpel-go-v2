package qsignserver

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/linuxqq319"
	"qsign/internal/sign"
	"qsign/internal/signbackend"
)

func TestBuildLinuxQQSignersPinsBackendToAnalyzedVersion(t *testing.T) {
	signers, err := signbackend.BuildLinuxQQSigners([]config.Protocol{{
		Version: linuxqq319.Version,
		Backend: config.BackendLinuxQQ319,
	}})
	if err != nil {
		t.Fatalf("BuildLinuxQQSigners: %v", err)
	}
	if len(signers) != 1 || signers[linuxqq319.Version] == nil {
		t.Fatalf("built signers = %#v", signers)
	}

	for _, protocol := range []config.Protocol{
		{Version: "linux-qq-latest", Backend: config.BackendLinuxQQ319},
		{Version: linuxqq319.Version, Backend: "unknown"},
		{Version: linuxqq319.Version, Backend: config.BackendLinuxQQ319, InitField3Hex: "xyz"},
	} {
		if _, err := signbackend.BuildLinuxQQSigners([]config.Protocol{protocol}); err == nil {
			t.Fatalf("accepted invalid signer profile: %+v", protocol)
		}
	}
}

func TestLinuxQQProfileAppliesConfiguredInitField3(t *testing.T) {
	signers, err := signbackend.BuildLinuxQQSigners([]config.Protocol{{
		Version:       linuxqq319.Version,
		Backend:       config.BackendLinuxQQ319,
		InitField3Hex: "70726f62652d43",
	}})
	if err != nil {
		t.Fatalf("BuildLinuxQQSigners: %v", err)
	}
	sess, err := signbackend.ConfiguredSessionFetcher(nil, signers).Fetch(context.Background(), env.Data{}, linuxqq319.Version)
	if err != nil {
		t.Fatalf("fetch configured signer: %v", err)
	}
	result, err := sess.Sign(context.Background(), sign.Request{
		Cmd: "wtlogin.login", Buffer: []byte{0x0a, 0x0b}, Seq: 10001,
	})
	if err != nil {
		t.Fatalf("sign with configured init field3: %v", err)
	}
	if got, want := hex.EncodeToString(result.Extra), "120770726f62652d43"; got != want {
		t.Fatalf("extra = %s, want %s", got, want)
	}
}

func TestServiceRoutesLinuxProfileToPureGoSigner(t *testing.T) {
	const version = "linux-qq-3.2.19-39038"
	configData := `{
		"key": "",
		"init_version": "linux-qq-3.2.19-39038",
		"allowed_versions": ["linux-qq-3.2.19-39038"],
		"protocols": [{
			"version": "linux-qq-3.2.19-39038",
			"backend": "linux_qq_3_2_19",
			"init_field3_hex": "",
			"enable": true
		}],
		"prestart": {"enable": false},
		"stats": {"enable": false}
	}`
	configPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(configPath, []byte(configData), 0o600); err != nil {
		t.Fatal(err)
	}
	service, err := New(Options{ConfigPath: configPath, RepoRoot: t.TempDir()})
	if err != nil {
		t.Fatalf("New service: %v", err)
	}
	t.Cleanup(func() {
		if err := service.Close(t.Context()); err != nil {
			t.Errorf("Close service: %v", err)
		}
	})

	requestBody := `{"uin":"10001","version":"linux-qq-3.2.19-39038","cmd":"wtlogin.login","buffer":"0011223344556677","seq":10002}`
	request := httptest.NewRequest(http.MethodPost, "/sign", strings.NewReader(requestBody))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	service.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("/sign status = %d, body=%s", response.Code, response.Body.String())
	}
	var result struct {
		Code int `json:"code"`
		Data struct {
			Sign    string `json:"sign"`
			Extra   string `json:"extra"`
			Token   string `json:"token"`
			Version string `json:"version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode /sign response: %v", err)
	}
	if result.Code != 0 || len(result.Data.Sign) != 64 || result.Data.Extra != "" || result.Data.Token != "" || result.Data.Version != version {
		t.Fatalf("unexpected /sign result: %+v", result)
	}
}

func TestLinuxQQSessionOnlySupportsSign(t *testing.T) {
	signer, err := linuxqq319.NewSigner(linuxqq319.Options{Clock: func() time.Time { return time.Unix(1_700_000_000, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := signbackend.ConfiguredSessionFetcher(nil, map[string]*linuxqq319.Signer{
		linuxqq319.Version: signer,
	}).Fetch(t.Context(), env.Data{}, linuxqq319.Version)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.GetEst(t.Context()); err == nil || !strings.Contains(err.Error(), "supports only /sign") {
		t.Fatalf("GetEst error = %v, want sign-only error", err)
	}
}
