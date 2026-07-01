package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"qrapi-compat/internal/proxy"
	"qsign/pkg/qsignweb"
)

func main() {
	listen := flag.String("listen", envDefault("QRAPI_COMPAT_LISTEN", "127.0.0.1:8090"), "listen address")
	upstream := flag.String("upstream", envDefault("QRAPI_COMPAT_UPSTREAM", "http://127.0.0.1:8088"), "qsign-web upstream base URL")
	apiKey := flag.String("api-key", envDefault("QRAPI_COMPAT_API_KEY", ""), "optional qsign-web API key")
	timeout := flag.Duration("timeout", envDurationDefault("QRAPI_COMPAT_TIMEOUT", 70*time.Second), "upstream request timeout")
	embedded := flag.Bool("embedded-qsign", envBoolDefault("QRAPI_COMPAT_EMBEDDED_QSIGN", true), "embed qsign-web handler instead of calling an external upstream")
	configPath := flag.String("config", envDefault("QRAPI_COMPAT_QSIGN_CONFIG", defaultConfigPath()), "qsign config.json path for embedded mode")
	repoRoot := flag.String("repo-root", envDefault("QRAPI_COMPAT_QSIGN_REPO_ROOT", defaultRepoRoot()), "repository root for embedded qsign mode")
	engine := flag.String("engine", envDefault("QRAPI_COMPAT_QSIGN_ENGINE", "unicorn"), "qsign engine for embedded mode")
	flag.Parse()

	var qsignService *qsignweb.Service
	var upstreamHandler http.Handler
	defaultVersion := envDefault("QRAPI_COMPAT_DEFAULT_VERSION", "")
	if *embedded {
		var err error
		qsignService, err = qsignweb.New(qsignweb.Options{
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
		Upstream:        *upstream,
		UpstreamHandler: upstreamHandler,
		APIKey:          *apiKey,
		DefaultVersion:  defaultVersion,
		Timeout:         *timeout,
	})
	if err != nil {
		log.Fatalf("create qrapi compat server: %v", err)
	}

	if *embedded {
		log.Printf("qrapi-compat listening on %s, embedded qsign config=%s repo-root=%s engine=%s", *listen, *configPath, *repoRoot, *engine)
	} else {
		log.Printf("qrapi-compat listening on %s, upstream %s", *listen, *upstream)
	}
	if err := http.ListenAndServe(*listen, server.Handler()); err != nil {
		log.Fatalf("serve: %v", err)
	}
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
