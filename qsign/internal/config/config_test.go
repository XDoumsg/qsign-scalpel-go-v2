package config

import (
	"path/filepath"
	"testing"
)

func TestLoadKotlinConfig(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "..", "qsign", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.InitVersion != "9.3.15" {
		t.Fatalf("InitVersion = %q", cfg.InitVersion)
	}
	if cfg.Runtime.MemcpyDetection == nil || *cfg.Runtime.MemcpyDetection != 1 {
		t.Fatalf("Runtime.MemcpyDetection = %v", cfg.Runtime.MemcpyDetection)
	}
	if protocol, ok := cfg.Protocol("9.3.15"); !ok {
		t.Fatal("missing 9.3.15 protocol")
	} else if protocol.Qua != "V1_AND_SQ_9.3.15_14880_YYB_D" || protocol.Code != "14880" || protocol.AppID != 537369799 {
		t.Fatalf("9.3.15 protocol = %+v", protocol)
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
