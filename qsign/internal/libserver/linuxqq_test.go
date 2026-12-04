package libserver

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestQsignServerCommandPathRoutesLinuxProfile(t *testing.T) {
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
	instance, err := Start(Options{
		ConfigPath: configPath,
		RepoRoot:   t.TempDir(),
		Addr:       "127.0.0.1:0",
		Engine:     "unicorn",
	})
	if err != nil {
		t.Fatalf("Start qsign-server: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := instance.Stop(ctx); err != nil {
			t.Errorf("Stop qsign-server: %v", err)
		}
	}()

	baseURL := "http://" + instance.Addr()
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Get(baseURL + "/health")
	if err != nil {
		t.Fatalf("GET /health: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("GET /health status = %d", response.StatusCode)
	}

	body := `{"uin":"10001","version":"linux-qq-3.2.19-39038","cmd":"wtlogin.login","buffer":"0a0b0c0d0e0f","seq":10001}`
	request, err := http.NewRequest(http.MethodPost, baseURL+"/sign", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err = client.Do(request)
	if err != nil {
		t.Fatalf("POST /sign: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("POST /sign status = %d", response.StatusCode)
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
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatalf("decode /sign response: %v", err)
	}
	if result.Code != 0 || len(result.Data.Sign) != 64 || result.Data.Extra != "" || result.Data.Token != "" || result.Data.Version != version {
		t.Fatalf("unexpected /sign result: %+v", result)
	}
}
