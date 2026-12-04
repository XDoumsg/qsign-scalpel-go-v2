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

// TestQsignServerCommandPathRoutesLinuxProfile 是纯算的端到端验收：
// 起一个只声明 Linux profile 的 qsign-server，打 /health 和 /sign，
// 断言返回 64 位十六进制 sign、空 extra、空 token。
// 这条用例不依赖任何 Android 会话或引擎样本，纯算链路断了会直接失败。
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
		// 关闭超时给到 20s：并行跑整包测试时链接与 CPU 抢占会把 Stop 拖到 5s 以上，
		// 超时后会误报成停止失败，掩盖真正要验证的 /sign 路由行为。
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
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
