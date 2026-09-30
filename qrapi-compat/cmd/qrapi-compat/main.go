package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
	"qrapi-compat/internal/proxy"
	"qsign/pkg/qsignserver"
)

func main() {
	listen := flag.String("listen", envDefault("QRAPI_COMPAT_LISTEN", "127.0.0.1:8090"), "listen address")
	upstream := flag.String("upstream", envDefault("QRAPI_COMPAT_UPSTREAM", "http://127.0.0.1:8088"), "qsign server upstream base URL")
	apiKey := flag.String("api-key", envDefault("QRAPI_COMPAT_API_KEY", ""), "optional qsign server API key")
	timeout := flag.Duration("timeout", envDurationDefault("QRAPI_COMPAT_TIMEOUT", 70*time.Second), "upstream request timeout")
	embedded := flag.Bool("embedded-qsign", envBoolDefault("QRAPI_COMPAT_EMBEDDED_QSIGN", true), "embed qsign handler instead of calling an external upstream")
	configPath := flag.String("config", envDefault("QRAPI_COMPAT_QSIGN_CONFIG", defaultConfigPath()), "qsign config.json path for embedded mode")
	repoRoot := flag.String("repo-root", envDefault("QRAPI_COMPAT_QSIGN_REPO_ROOT", defaultRepoRoot()), "repository root for embedded qsign mode")
	engine := flag.String("engine", envDefault("QRAPI_COMPAT_QSIGN_ENGINE", "unicorn"), "qsign engine for embedded mode: unicorn, dynarmic, hypervisor, or kvm (Linux ARM64; requires a kvm build)")
	portDefaultVersionsRaw := flag.String("port-default-versions", envDefault("QRAPI_COMPAT_PORT_DEFAULT_VERSIONS", ""), "comma-separated port fallback qsign versions, for example 8090=9.1.55,8091=8.9.68")
	flag.Parse()

	fileConfig := loadCompatConfig(*configPath)
	if !flagChanged("listen") && os.Getenv("QRAPI_COMPAT_LISTEN") == "" && len(fileConfig.Listen) > 0 {
		*listen = strings.Join(fileConfig.Listen, ",")
	}
	if !flagChanged("engine") && os.Getenv("QRAPI_COMPAT_QSIGN_ENGINE") == "" && fileConfig.Engine != "" {
		*engine = fileConfig.Engine
	}
	defaultVersion := envDefault("QRAPI_COMPAT_DEFAULT_VERSION", "")
	if defaultVersion == "" {
		defaultVersion = fileConfig.DefaultVersion
	}
	portDefaultVersions := fileConfig.PortDefaultVersions
	if flagChanged("port-default-versions") || os.Getenv("QRAPI_COMPAT_PORT_DEFAULT_VERSIONS") != "" {
		portDefaultVersions = parsePortDefaultVersions(*portDefaultVersionsRaw)
	}

	var qsignService *qsignserver.Service
	var upstreamHandler http.Handler
	if *embedded {
		var err error
		qsignService, err = qsignserver.New(qsignserver.Options{
			ConfigPath: *configPath,
			RepoRoot:   *repoRoot,
			Engine:     *engine,
		})
		if err != nil {
			log.Fatalf("create embedded qsign service: %v", err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := qsignService.Close(ctx); err != nil {
				log.Printf("close embedded qsign service: %v", err)
			}
		}()
		upstreamHandler = qsignService.Handler()
		if *apiKey == "" {
			*apiKey = qsignService.APIKey()
		}
		if defaultVersion == "" {
			defaultVersion = qsignService.DefaultVersion()
		}
	}

	server, err := proxy.NewServer(proxy.Config{
		Upstream:            *upstream,
		UpstreamHandler:     upstreamHandler,
		APIKey:              *apiKey,
		DefaultVersion:      defaultVersion,
		PortDefaultVersions: portDefaultVersions,
		Timeout:             *timeout,
		StatsRecorder:       qsignService,
		TrustNginxIP:        fileConfig.TrustNginxIP,
	})
	if err != nil {
		log.Fatalf("create qrapi compat server: %v", err)
	}

	listenAddrs := parseListenAddrs(*listen)
	if *embedded {
		log.Printf("qrapi-compat listening on %s, embedded qsign config=%s repo-root=%s engine=%s", strings.Join(listenAddrs, ","), *configPath, *repoRoot, *engine)
	} else {
		log.Printf("qrapi-compat listening on %s, upstream %s", strings.Join(listenAddrs, ","), *upstream)
	}
	log.Printf("qrapi-compat proxy_protocol=%t trust_nginx_ip=%t", fileConfig.ProxyProtocol, fileConfig.TrustNginxIP)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serveAll(ctx, listenAddrs, server.Handler(), fileConfig.ProxyProtocol); err != nil {
		log.Fatalf("serve: %v", err)
	}
}

type compatFileConfig struct {
	Listen              []string
	Engine              string
	DefaultVersion      string
	PortDefaultVersions map[string]string
	ProxyProtocol       bool
	TrustNginxIP        bool
}

func loadCompatConfig(path string) compatFileConfig {
	data, err := os.ReadFile(path)
	if err != nil {
		return compatFileConfig{}
	}
	var raw struct {
		Server struct {
			ProxyProtocol bool `json:"proxy_protocol"`
			TrustNginxIP  bool `json:"trust_nginx_ip"`
		} `json:"server"`
		QRAPICompat struct {
			Listen              listenList        `json:"listen"`
			Engine              string            `json:"engine"`
			DefaultVersion      string            `json:"default_version"`
			PortDefaultVersions map[string]string `json:"port_default_versions"`
			PortVersions        map[string]string `json:"port_versions"`
		} `json:"qrapi_compat"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return compatFileConfig{}
	}
	portVersions := raw.QRAPICompat.PortDefaultVersions
	if len(portVersions) == 0 {
		portVersions = raw.QRAPICompat.PortVersions
	}
	return compatFileConfig{
		Listen:              raw.QRAPICompat.Listen,
		Engine:              strings.TrimSpace(raw.QRAPICompat.Engine),
		DefaultVersion:      strings.TrimSpace(raw.QRAPICompat.DefaultVersion),
		PortDefaultVersions: normalizePortDefaultVersions(portVersions),
		ProxyProtocol:       raw.Server.ProxyProtocol,
		TrustNginxIP:        raw.Server.TrustNginxIP,
	}
}

type listenList []string

func (l *listenList) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*l = parseListenAddrs(single)
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	var out []string
	for _, item := range list {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	*l = out
	return nil
}

func envDefault(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func envDurationDefault(key string, fallback time.Duration) time.Duration {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	value, err := time.ParseDuration(raw)
	if err != nil {
		return fallback
	}
	return value
}

func envBoolDefault(key string, fallback bool) bool {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	switch raw {
	case "1", "true", "TRUE", "yes", "YES", "on", "ON":
		return true
	case "0", "false", "FALSE", "no", "NO", "off", "OFF":
		return false
	default:
		return fallback
	}
}

func parsePortDefaultVersions(raw string) map[string]string {
	out := map[string]string{}
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		port, version, ok := strings.Cut(item, "=")
		if !ok {
			log.Fatalf("invalid --port-default-versions item %q, want port=version", item)
		}
		port = strings.TrimSpace(strings.TrimPrefix(port, ":"))
		version = strings.TrimSpace(version)
		if port == "" || version == "" {
			log.Fatalf("invalid --port-default-versions item %q, want port=version", item)
		}
		out[port] = version
	}
	return out
}

func normalizePortDefaultVersions(in map[string]string) map[string]string {
	out := map[string]string{}
	for port, version := range in {
		port = strings.TrimSpace(strings.TrimPrefix(port, ":"))
		version = strings.TrimSpace(version)
		if port != "" && version != "" {
			out[port] = version
		}
	}
	return out
}

func flagChanged(name string) bool {
	changed := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			changed = true
		}
	})
	return changed
}

func parseListenAddrs(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		return []string{"127.0.0.1:8090"}
	}
	return out
}

func serveAll(ctx context.Context, addrs []string, handler http.Handler, proxyProtocol bool) error {
	errs := make(chan error, len(addrs))
	servers := make([]*http.Server, 0, len(addrs))
	for _, addr := range addrs {
		srv := &http.Server{Addr: addr, Handler: handler}
		servers = append(servers, srv)
		go func() {
			ln, err := net.Listen("tcp", addr)
			if err == nil {
				serveListener := ln
				if proxyProtocol {
					serveListener = &proxyproto.Listener{
						Listener:          ln,
						ReadHeaderTimeout: 2 * time.Second,
					}
				}
				err = srv.Serve(serveListener)
			}
			if errors.Is(err, http.ErrServerClosed) {
				err = nil
			}
			errs <- err
		}()
	}
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, srv := range servers {
			if err := srv.Shutdown(shutdownCtx); err != nil {
				_ = srv.Close()
			}
		}
		for range servers {
			if err := <-errs; err != nil {
				return err
			}
		}
		return nil
	}
}

func defaultRepoRoot() string {
	cwd, err := os.Getwd()
	if err != nil {
		return ".."
	}
	if filepath.Base(cwd) == "qrapi-compat" {
		return ".."
	}
	return cwd
}

func defaultConfigPath() string {
	return filepath.Join(defaultRepoRoot(), "qsign", "config.json")
}
