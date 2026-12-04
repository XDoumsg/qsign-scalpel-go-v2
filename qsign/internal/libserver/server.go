package libserver

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
	"qsign/internal/api"
	"qsign/internal/config"
	"qsign/internal/profile"
	"qsign/internal/session"
	"qsign/internal/signbackend"
	"qsign/internal/stats"
)

type Options struct {
	ConfigPath string
	RepoRoot   string
	Addr       string
	Engine     string
}

type Instance struct {
	server   *http.Server
	manager  *session.Manager
	stats    *stats.Collector
	done     chan struct{}
	serveErr error
	addr     string
	once     sync.Once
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
	// 纯算 signer 与 Android 会话并存：先按配置建好 Linux profile 的 signer，
	// 配置非法（backend/version/init_field3 不匹配）在这里就失败，
	// 而不是等到第一个 /sign 请求才暴露。
	linuxSigners, err := signbackend.BuildLinuxQQSigners(cfg.Protocols)
	if err != nil {
		return nil, fmt.Errorf("configure Linux QQ signer: %w", err)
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

	// 命中纯算 profile 的版本直接走 signer，其余版本回落到 manager（Android FEKit + 模拟器）。
	apiServer := api.New(signbackend.ConfiguredSessionFetcher(manager, linuxSigners))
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
	addr := strings.TrimSpace(opts.Addr)
	if addr == "" {
		addr = ConfigAddr(cfg)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		_ = manager.Close()
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}
	serveListener := ln
	if cfg.Server.ProxyProtocol {
		serveListener = &proxyproto.Listener{
			Listener:          ln,
			ReadHeaderTimeout: 2 * time.Second,
		}
	}
	fmt.Printf("[qsign] server proxy_protocol=%t trust_nginx_ip=%t\n", cfg.Server.ProxyProtocol, cfg.Server.TrustNginxIP)

	inst := &Instance{
		server:  &http.Server{Handler: handler},
		manager: manager,
		stats:   statsCollector,
		done:    make(chan struct{}),
		addr:    ln.Addr().String(),
	}
	go func() {
		err := inst.server.Serve(serveListener)
		if err == http.ErrServerClosed {
			err = nil
		}
		inst.serveErr = err
		close(inst.done)
	}()
	return inst, nil
}

func (i *Instance) Addr() string {
	if i == nil {
		return ""
	}
	return i.addr
}

func (i *Instance) Wait() error {
	if i == nil {
		return nil
	}
	<-i.done
	return i.serveErr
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
		case <-i.done:
			if err == nil {
				err = i.serveErr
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
