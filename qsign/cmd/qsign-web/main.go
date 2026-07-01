package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"qsign/internal/api"
	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/profile"
	"qsign/internal/session"
	"qsign/internal/stats"
)

func main() {
	defaultConfig := filepath.Join("..", "qsign", "config.json")
	configPath := flag.String("config", defaultConfig, "path to qsign config.json")
	repoRoot := flag.String("repo-root", "..", "repository root used to resolve qsign library paths")
	addr := flag.String("addr", "", "listen address, default config server host:port")
	engine := flag.String("engine", "unicorn", "emulation engine")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	controls := profile.RuntimeControlsFromEnv(os.Getenv)
	manager, err := session.NewManager(session.ManagerOptions{
		RepoRoot:   *repoRoot,
		Config:     cfg,
		Engine:     *engine,
		Verbose:    controls.Verbose,
		Epoch:      controls.Epoch,
		RandomSeed: controls.RandomSeed,
		UID:        profile.RuntimeUID(controls.Epoch, controls.UID),
		PID:        controls.PID,
		PPID:       controls.PPID,
	})
	if err != nil {
		log.Fatalf("create manager: %v", err)
	}
	defer manager.Close()

	server := api.New(func(ctx context.Context, envData env.Data, version string) (api.Session, error) {
		return manager.Fetch(ctx, envData, version)
	})
	server.Sessions = manager
	server.Config = cfg
	server.APIKey = cfg.Key
	statsCollector, err := stats.Open(stats.Options{Config: cfg.Stats, BaseDir: filepath.Dir(*configPath), Logger: log.Default()})
	if err != nil {
		log.Fatalf("open stats: %v", err)
	}
	if statsCollector != nil {
		defer statsCollector.Close(context.Background())
		server.Stats = statsCollector
	}

	listenAddr := strings.TrimSpace(*addr)
	if listenAddr == "" {
		listenAddr = configAddr(cfg)
	}
	log.Printf("qsign web server listening on %s", listenAddr)
	if err := http.ListenAndServe(listenAddr, apiPrefixHandler(server.Handler())); err != nil {
		log.Fatalf("serve: %v", err)
	}
}

func apiPrefixHandler(next http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			r2 := new(http.Request)
			*r2 = *r
			r2.URL = copyURL(r.URL)
			r2.URL.Path = strings.TrimPrefix(r.URL.Path, "/api")
			next.ServeHTTP(w, r2)
			return
		}
		next.ServeHTTP(w, r)
	}))
	return mux
}

func copyURL(u *url.URL) *url.URL {
	if u == nil {
		return &url.URL{}
	}
	v := *u
	return &v
}

func configAddr(cfg *config.Config) string {
	host := strings.TrimSpace(cfg.Server.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	port := cfg.Server.Port
	if port == 0 {
		port = 8080
	}
	return net.JoinHostPort(host, fmt.Sprintf("%d", port))
}
