package libserver

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"qsign/internal/api"
	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/profile"
	"qsign/internal/session"
	"qsign/internal/stats"
)

type Options struct {
	ConfigPath string
	RepoRoot   string
	Addr       string
	Engine     string
	Web        bool
}

type Instance struct {
	server  *http.Server
	manager *session.Manager
	stats   *stats.Collector
	done    chan error
	addr    string
	once    sync.Once
}

func Start(opts Options) (*Instance, error) {
	configPath := strings.TrimSpace(opts.ConfigPath)
	if configPath == "" {
		configPath = "../qsign/config.json"
	}
	repoRoot := strings.TrimSpace(opts.RepoRoot)
	if repoRoot == "" {
		repoRoot = ".."
	}
	engine := strings.TrimSpace(opts.Engine)
	if engine == "" {
		engine = "unicorn"
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	controls := profile.RuntimeControlsFromEnv(os.Getenv)
	manager, err := session.NewManager(session.ManagerOptions{
		RepoRoot:   repoRoot,
		Config:     cfg,
		Engine:     engine,
		Verbose:    controls.Verbose,
		Epoch:      controls.Epoch,
		RandomSeed: controls.RandomSeed,
		UID:        profile.RuntimeUID(controls.Epoch, controls.UID),
		PID:        controls.PID,
		PPID:       controls.PPID,
	})
	if err != nil {
		return nil, fmt.Errorf("create manager: %w", err)
	}

	apiServer := api.New(func(ctx context.Context, envData env.Data, version string) (api.Session, error) {
		return manager.Fetch(ctx, envData, version)
	})
	apiServer.Sessions = manager
	apiServer.Config = cfg
	apiServer.APIKey = cfg.Key
	statsCollector, err := stats.Open(stats.Options{Config: cfg.Stats, BaseDir: filepath.Dir(configPath)})
	if err != nil {
		_ = manager.Close()
		return nil, fmt.Errorf("open stats: %w", err)
	}
	if statsCollector != nil {
		apiServer.Stats = statsCollector
	}

	handler := apiServer.Handler()
	if opts.Web {
		handler = APIPrefixHandler(handler)
	}
	addr := strings.TrimSpace(opts.Addr)
	if addr == "" {
		addr = ConfigAddr(cfg)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		_ = manager.Close()
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}

	inst := &Instance{
		server:  &http.Server{Handler: handler},
		manager: manager,
		stats:   statsCollector,
		done:    make(chan error, 1),
		addr:    ln.Addr().String(),
	}
	go func() {
		err := inst.server.Serve(ln)
		if err == http.ErrServerClosed {
			err = nil
		}
		inst.done <- err
	}()
	return inst, nil
}

func (i *Instance) Addr() string {
	if i == nil {
		return ""
	}
	return i.addr
}

func (i *Instance) Stop(ctx context.Context) error {
	if i == nil {
		return nil
	}
	var err error
	i.once.Do(func() {
		err = i.server.Shutdown(ctx)
		if err != nil {
			_ = i.server.Close()
		}
		if i.stats != nil {
			if closeErr := i.stats.Close(ctx); err == nil {
				err = closeErr
			}
		}
		if i.manager != nil {
			if closeErr := i.manager.Close(); err == nil {
				err = closeErr
			}
		}
		select {
		case serveErr := <-i.done:
			if err == nil {
				err = serveErr
			}
		case <-ctx.Done():
			if err == nil {
				err = ctx.Err()
			}
		case <-time.After(5 * time.Second):
			if err == nil {
				err = fmt.Errorf("server stop timed out")
			}
		}
	})
	return err
}

func ConfigAddr(cfg *config.Config) string {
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

func APIPrefixHandler(next http.Handler) http.Handler {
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
