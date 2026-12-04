package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// BackendLinuxQQ319 是 Linux QQ 纯算 signer 的 backend 标识。
// 它把协议配置和实现层绑定在一起：配置里写了这个值，就表示该版本走
// 纯 Go 签名路径，而不是 Android FEKit + 模拟器会话。
const BackendLinuxQQ319 = "linux_qq_3_2_19"

type Config struct {
	Server                          ServerConfig   `json:"server"`
	Key                             string         `json:"key"`
	Unidbg                          UnidbgConfig   `json:"unidbg"`
	CommonFiles                     string         `json:"common_files"`
	InitVersion                     string         `json:"init_version"`
	AllowedVersions                 []string       `json:"allowed_versions"`
	Protocols                       []Protocol     `json:"protocols"`
	ShareToken                      bool           `json:"share_token"`
	AutoRegister                    bool           `json:"auto_register"`
	MaxSessionCount                 int            `json:"max_session_count"`
	SessionMaxAgeSeconds            int            `json:"session_max_age_seconds"`
	SessionIdleTimeoutSeconds       int            `json:"session_idle_timeout_seconds"`
	SessionRotationConcurrencyLimit int            `json:"session_rotation_concurrency_limit"`
	SignConcurrencyLimit            int            `json:"sign_concurrency_limit"`
	Prestart                        PrestartConfig `json:"prestart"`
	Stats                           StatsConfig    `json:"stats"`
	Runtime                         RuntimeConfig  `json:"runtime"`
}

type ServerConfig struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	ProxyProtocol bool   `json:"proxy_protocol"`
	TrustNginxIP  bool   `json:"trust_nginx_ip"`
}

type UnidbgConfig struct {
	Dynarmic   bool `json:"dynarmic"`
	Unicorn    bool `json:"unicorn"`
	Hypervisor bool `json:"hypervisor"`
	Debug      bool `json:"debug"`
}

type StatsConfig struct {
	Enable               bool   `json:"enable"`
	Path                 string `json:"path"`
	RetentionDays        int    `json:"retention_days"`
	FlushIntervalSeconds int    `json:"flush_interval_seconds"`
	MaxDBSizeMB          int    `json:"max_db_size_mb"`
	IncludeHealth        bool   `json:"include_health"`
}

type RuntimeConfig struct {
	MemcpyDetection *int `json:"memcpy_detection"`
}

type PrestartConfig struct {
	Enable     bool              `json:"enable"`
	TTLSeconds int               `json:"ttl_seconds"`
	Versions   []PrestartVersion `json:"versions"`
}

type PrestartVersion struct {
	Version string `json:"version"`
	Count   int    `json:"count"`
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
	// Backend 为空时使用现有 Android FEKit session；Linux profile 使用纯 Go signer。
	// 保留为空是旧配置的兼容行为，因此不要给它加默认值。
	Backend string `json:"backend,omitempty"`
	// InitField3Hex 是 Linux QQ 原生 extra builder 观察到的初始化字段，十六进制编码。
	// 它只用于构造 signer：内容会参与签名并出现在 /sign 的 extra 里，
	// 但不应从版本列表接口回显，避免泄漏调用方注入的初始化参数。
	InitField3Hex string `json:"init_field3_hex,omitempty"`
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
	if !c.VersionAllowed(version) {
		return Protocol{}, false
	}
	for _, p := range c.Protocols {
		if p.Version == version {
			return p, true
		}
	}
	return Protocol{}, false
}

func (c *Config) VersionAllowed(version string) bool {
	if c == nil || len(c.AllowedVersions) == 0 {
		return true
	}
	for _, allowed := range c.AllowedVersions {
		if allowed == version {
			return true
		}
	}
	return false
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
