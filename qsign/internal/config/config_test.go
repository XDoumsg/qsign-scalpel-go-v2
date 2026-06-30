package config

import (
	"path/filepath"
	"testing"
)

func TestLoadKotlinConfig(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "..", "KQUnidbg", "qsign", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.InitVersion != "9.1.55" {
		t.Fatalf("InitVersion = %q", cfg.InitVersion)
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
	root := "/repo/KQUnidbg"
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
