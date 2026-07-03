package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLoadCompatConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	data := []byte(`{
  "init_version": "9.3.15",
  "server": {
    "proxy_protocol": true,
    "trust_nginx_ip": true
  },
  "qrapi_compat": {
    "listen": ["127.0.0.1:8090", "127.0.0.1:8091"],
    "engine": "dynarmic",
    "default_version": "9.1.55",
    "port_default_versions": {
      ":8090": "9.1.55",
      "8091": "8.9.68"
    }
  }
}`)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := loadCompatConfig(path)
	if !reflect.DeepEqual([]string(cfg.Listen), []string{"127.0.0.1:8090", "127.0.0.1:8091"}) {
		t.Fatalf("Listen = %#v", cfg.Listen)
	}
	if cfg.DefaultVersion != "9.1.55" {
		t.Fatalf("DefaultVersion = %q", cfg.DefaultVersion)
	}
	if cfg.Engine != "dynarmic" {
		t.Fatalf("Engine = %q", cfg.Engine)
	}
	if !cfg.ProxyProtocol || !cfg.TrustNginxIP {
		t.Fatalf("proxy switches = proxy_protocol:%t trust_nginx_ip:%t", cfg.ProxyProtocol, cfg.TrustNginxIP)
	}
	wantPorts := map[string]string{"8090": "9.1.55", "8091": "8.9.68"}
	if !reflect.DeepEqual(cfg.PortDefaultVersions, wantPorts) {
		t.Fatalf("PortDefaultVersions = %#v", cfg.PortDefaultVersions)
	}
}

func TestLoadCompatConfigAcceptsStringListenAndPortVersionsAlias(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	data := []byte(`{
  "qrapi_compat": {
    "listen": "127.0.0.1:8090,127.0.0.1:8091",
    "port_versions": {
      "8091": "8.9.68"
    }
  }
}`)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := loadCompatConfig(path)
	if !reflect.DeepEqual([]string(cfg.Listen), []string{"127.0.0.1:8090", "127.0.0.1:8091"}) {
		t.Fatalf("Listen = %#v", cfg.Listen)
	}
	if !reflect.DeepEqual(cfg.PortDefaultVersions, map[string]string{"8091": "8.9.68"}) {
		t.Fatalf("PortDefaultVersions = %#v", cfg.PortDefaultVersions)
	}
}
