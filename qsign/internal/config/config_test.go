package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadKotlinConfig(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "..", "qsign", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.InitVersion != "9.3.70" {
		t.Fatalf("InitVersion = %q", cfg.InitVersion)
	}
	if cfg.Server.ProxyProtocol || cfg.Server.TrustNginxIP {
		t.Fatalf("server proxy switches should default closed in config, server=%+v", cfg.Server)
	}
	if cfg.Runtime.MemcpyDetection == nil || *cfg.Runtime.MemcpyDetection != 1 {
		t.Fatalf("Runtime.MemcpyDetection = %v", cfg.Runtime.MemcpyDetection)
	}
	if protocol, ok := cfg.Protocol("9.3.70"); !ok {
		t.Fatal("missing 9.3.70 protocol")
	} else if protocol.Qua != "V1_AND_SQ_9.3.70_16410_YYB_D" || protocol.Code != "16410" || protocol.AppID != 537395438 {
		t.Fatalf("9.3.70 protocol = %+v", protocol)
	}
	protocol, ok := cfg.Protocol("9.1.16")
	if !ok {
		t.Fatal("missing 9.1.16 protocol")
	}
	if protocol.Qua != "V1_AND_SQ_9.1.16_8032_YYB_D" {
		t.Fatalf("Qua = %q", protocol.Qua)
	}
	if protocol.AppID != 537253687 {
		t.Fatalf("AppID = %d", protocol.AppID)
	}
	linuxProtocol, ok := cfg.Protocol("linux-qq-3.2.19-39038")
	if !ok {
		t.Fatal("missing Linux QQ 3.2.19-39038 profile")
	}
	if linuxProtocol.Backend != BackendLinuxQQ319 || linuxProtocol.InitField3Hex != "" {
		t.Fatalf("Linux QQ profile = %+v", linuxProtocol)
	}
}

func TestLoadPrestartConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	data := []byte(`{
		"init_version": "9.3.15",
		"prestart": {
			"enable": true,
			"ttl_seconds": 0,
			"versions": [
				{"version": "9.3.15", "count": 1},
				{"version": "8.9.68", "count": 0}
			]
		}
	}`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Prestart.Enable {
		t.Fatal("prestart should be enabled")
	}
	if cfg.Prestart.TTLSeconds != 0 {
		t.Fatalf("ttl_seconds = %d, want raw config value 0", cfg.Prestart.TTLSeconds)
	}
	if len(cfg.Prestart.Versions) != 2 || cfg.Prestart.Versions[0].Version != "9.3.15" || cfg.Prestart.Versions[0].Count != 1 {
		t.Fatalf("prestart versions = %+v", cfg.Prestart.Versions)
	}
}

func TestPaths(t *testing.T) {
	cfg := Config{CommonFiles: "library/common"}
	protocol := Protocol{Path: "library/9.1.16"}
	root := "/repo"
	if got := cfg.LibraryPath(root, protocol); got != filepath.Join(root, "qsign", "library/9.1.16", "libfekit.so") {
		t.Fatalf("LibraryPath = %q", got)
	}
	if got := cfg.PoxyLibraryPath(root, protocol); got != filepath.Join(root, "qsign", "library/9.1.16", "libpoxy.so") {
		t.Fatalf("PoxyLibraryPath = %q", got)
	}
	if got := cfg.DTConfigPath(root, protocol); got != filepath.Join(root, "qsign", "library/9.1.16", "dtconfig.json") {
		t.Fatalf("DTConfigPath = %q", got)
	}
	if got := cfg.CommonFilesPath(root); got != filepath.Join(root, "qsign", "library/common") {
		t.Fatalf("CommonFilesPath = %q", got)
	}
}

func TestAllowedVersionsRestrictsProtocolLookup(t *testing.T) {
	cfg := Config{
		AllowedVersions: []string{"9.1.55"},
		Protocols: []Protocol{
			{Version: "9.1.55"},
			{Version: "8.9.68"},
		},
	}
	if _, ok := cfg.Protocol("9.1.55"); !ok {
		t.Fatal("expected allowed protocol")
	}
	if _, ok := cfg.Protocol("8.9.68"); ok {
		t.Fatal("expected disallowed protocol to be hidden")
	}
}
