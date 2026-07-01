package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type Config struct {
	Server                          ServerConfig `json:"server"`
	Key                             string       `json:"key"`
	Unidbg                          UnidbgConfig `json:"unidbg"`
	CommonFiles                     string       `json:"common_files"`
	InitVersion                     string       `json:"init_version"`
	Protocols                       []Protocol   `json:"protocols"`
	ShareToken                      bool         `json:"share_token"`
	AutoRegister                    bool         `json:"auto_register"`
	MaxSessionCount                 int          `json:"max_session_count"`
	SessionMaxAgeSeconds            int          `json:"session_max_age_seconds"`
	SessionIdleTimeoutSeconds       int          `json:"session_idle_timeout_seconds"`
	SessionRotationConcurrencyLimit int          `json:"session_rotation_concurrency_limit"`
	SignConcurrencyLimit            int          `json:"sign_concurrency_limit"`
}

type ServerConfig struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

type UnidbgConfig struct {
	Dynarmic   bool `json:"dynarmic"`
	Unicorn    bool `json:"unicorn"`
	Hypervisor bool `json:"hypervisor"`
	Debug      bool `json:"debug"`
}

type Protocol struct {
	Enable      bool   `json:"enable"`
	Path        string `json:"path"`
	Count       int    `json:"count"`
	Qua         string `json:"qua"`
	Version     string `json:"version"`
	Code        string `json:"code"`
	PackageName string `json:"package_name"`
	AppID       int    `json:"appid"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.CommonFiles == "" {
		cfg.CommonFiles = aliasString(data, "commonFiles")
	}
	if cfg.InitVersion == "" {
		cfg.InitVersion = aliasString(data, "initVersion")
	}
	if !cfg.ShareToken {
		cfg.ShareToken = aliasBool(data, "shareToken")
	}
	if !cfg.AutoRegister {
		cfg.AutoRegister = aliasBool(data, "autoRegister")
	}
	return &cfg, nil
}

func (c *Config) Protocol(version string) (Protocol, bool) {
	for _, p := range c.Protocols {
		if p.Version == version {
			return p, true
		}
	}
	return Protocol{}, false
}

func (c *Config) MustProtocol(version string) (Protocol, error) {
	p, ok := c.Protocol(version)
	if !ok {
		return Protocol{}, fmt.Errorf("protocol %q not found", version)
	}
	return p, nil
}

func (c *Config) LibraryPath(root string, protocol Protocol) string {
	return filepath.Join(root, "qsign", protocol.Path, "libfekit.so")
}

func (c *Config) PoxyLibraryPath(root string, protocol Protocol) string {
	return filepath.Join(root, "qsign", protocol.Path, "libpoxy.so")
}

func (c *Config) DTConfigPath(root string, protocol Protocol) string {
	return filepath.Join(root, "qsign", protocol.Path, "dtconfig.json")
}

func (c *Config) CommonFilesPath(root string) string {
	return filepath.Join(root, "qsign", c.CommonFiles)
}

func aliasString(data []byte, key string) string {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return ""
	}
	var value string
	if rawValue, ok := raw[key]; ok {
		_ = json.Unmarshal(rawValue, &value)
	}
	return value
}

func aliasBool(data []byte, key string) bool {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return false
	}
	var value bool
	if rawValue, ok := raw[key]; ok {
		_ = json.Unmarshal(rawValue, &value)
	}
	return value
}
