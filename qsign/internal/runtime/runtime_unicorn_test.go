//go:build unicorn

package runtime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/sign"
)

func TestNewLoadsLibfekit(t *testing.T) {
	skipIfUnicornUnavailable(t)

	repoRoot := filepath.Clean(filepath.Join("..", "..", ".."))
	cfg, err := config.Load(filepath.Join(repoRoot, "qsign", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	protocol, err := cfg.MustProtocol("9.1.16")
	if err != nil {
		t.Fatal(err)
	}

	rt, err := New(Options{
		RepoRoot: repoRoot,
		Config:   cfg,
		Protocol: protocol,
		Env: env.Data{
			UIN:       10086,
			AndroidID: "fa88ca2833f243c5",
			GUID:      "123456789123456789123456789123456789",
			Qimei36:   "",
			Protocol:  protocol,
		},
		Engine: "unicorn",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	if rt.Module == nil {
		t.Fatal("expected loaded module")
	}
	if rt.Module.Name != "libfekit.so" {
		t.Fatalf("module name = %q", rt.Module.Name)
	}
	if rt.Emu.Engine() != "unicorn" {
		t.Fatalf("engine = %q", rt.Emu.Engine())
	}
}

func TestSignMatchesBaselineShape(t *testing.T) {
	skipIfUnicornUnavailable(t)

	repoRoot := filepath.Clean(filepath.Join("..", "..", ".."))
	cfg, protocol := loadRuntimeConfig(t, repoRoot)
	rt, err := New(Options{
		RepoRoot: repoRoot,
		Config:   cfg,
		Protocol: protocol,
		Env: env.Data{
			UIN:       10086,
			AndroidID: "fa88ca2833f243c5",
			GUID:      "123456789123456789123456789123456789",
			Qimei36:   "",
			Protocol:  protocol,
		},
		Engine: "unicorn",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	if err := rt.InitFEKit(); err != nil {
		t.Fatal(err)
	}
	result, err := rt.Sign(sign.Request{
		Qua:    protocol.Qua,
		Cmd:    "wtlogin.login",
		Buffer: []byte{0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F},
		Seq:    10001,
		UIN:    "1911085102",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.HasNonEmptyPart() {
		t.Fatal("expected non-empty SignResult part")
	}

	baseline := loadBaseline(t, repoRoot)
	if protocol.Version != baseline.Input.Version {
		t.Fatalf("version = %q, baseline = %q", protocol.Version, baseline.Input.Version)
	}
	if protocol.Qua != baseline.Input.Qua {
		t.Fatalf("qua = %q, baseline = %q", protocol.Qua, baseline.Input.Qua)
	}
	if len(result.Extra) == 0 {
		t.Fatal("expected non-empty extra")
	}
	if len(rt.Global.Packets()) != baseline.PacketCount() {
		t.Fatalf("packet count = %d, baseline = %d", len(rt.Global.Packets()), baseline.PacketCount())
	}
}

func TestInitFEKitCapturesPackets(t *testing.T) {
	skipIfUnicornUnavailable(t)

	repoRoot := filepath.Clean(filepath.Join("..", "..", ".."))
	cfg, err := config.Load(filepath.Join(repoRoot, "qsign", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	protocol, err := cfg.MustProtocol("9.1.16")
	if err != nil {
		t.Fatal(err)
	}

	rt, err := New(Options{
		RepoRoot: repoRoot,
		Config:   cfg,
		Protocol: protocol,
		Env: env.Data{
			UIN:       10086,
			AndroidID: "fa88ca2833f243c5",
			GUID:      "123456789123456789123456789123456789",
			Qimei36:   "",
			Protocol:  protocol,
		},
		Engine: "unicorn",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	if err := rt.InitFEKit(); err != nil {
		t.Fatal(err)
	}
	packets := rt.Global.Packets()
	if len(packets) == 0 {
		t.Fatal("expected ChannelProxy packets after FEKit init")
	}
	if packets[0].Cmd == "" || packets[0].DataHex == "" {
		t.Fatalf("unexpected packet: %+v", packets[0])
	}
}

func skipIfUnicornUnavailable(t *testing.T) {
	t.Helper()
	if os.Getenv("GONIDBG_UNICORN") != "" || firstExistingPath(
		"/opt/homebrew/lib/libunicorn.2.dylib",
		"/opt/homebrew/lib/libunicorn.dylib",
		"/usr/local/lib/libunicorn.2.dylib",
		"/usr/local/lib/libunicorn.dylib",
		"/opt/homebrew/Cellar/unicorn/2.1.4/lib/libunicorn.2.dylib",
		"/opt/homebrew/Cellar/unicorn/2.1.4/lib/libunicorn.dylib",
	) != "" {
		return
	}
	matches, _ := filepath.Glob("/opt/homebrew/Cellar/unicorn/*/lib/libunicorn*.dylib")
	if len(matches) == 0 {
		matches, _ = filepath.Glob("/usr/local/Cellar/unicorn/*/lib/libunicorn*.dylib")
	}
	if len(matches) == 0 {
		t.Skip("libunicorn is required for unicorn integration test")
	}
}

func firstExistingPath(paths ...string) string {
	for _, path := range paths {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}

func loadRuntimeConfig(t *testing.T, repoRoot string) (*config.Config, config.Protocol) {
	t.Helper()
	cfg, err := config.Load(filepath.Join(repoRoot, "qsign", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	protocol, err := cfg.MustProtocol("9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	return cfg, protocol
}

type baselineFile struct {
	Input struct {
		Version string `json:"version"`
		Qua     string `json:"qua"`
	} `json:"input"`
	Result struct {
		Extra string `json:"extra"`
	} `json:"result"`
	Packets []struct {
		Cmd        string `json:"cmd"`
		DataHex    string `json:"dataHex"`
		CallbackID int64  `json:"callbackId"`
	} `json:"packets"`
}

func (b baselineFile) PacketCount() int {
	return len(b.Packets)
}

func loadBaseline(t *testing.T, repoRoot string) baselineFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, "docs", "baselines", "qsign-9.1.16-smoke.json"))
	if err != nil {
		t.Fatal(err)
	}
	var baseline baselineFile
	if err := json.Unmarshal(data, &baseline); err != nil {
		t.Fatal(err)
	}
	return baseline
}
