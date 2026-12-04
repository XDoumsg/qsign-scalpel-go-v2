package qsignserver

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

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
	Engine     string
	Logger     *log.Logger
}

type Service struct {
	handler        http.Handler
	manager        *session.Manager
	stats          *stats.Collector
	apiKey         string
	defaultVersion string
}

func New(opts Options) (*Service, error) {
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

	logger := opts.Logger
	if logger == nil {
		logger = log.Default()
	}
	statsCollector, err := stats.Open(stats.Options{Config: cfg.Stats, BaseDir: filepath.Dir(configPath), Logger: logger})
	if err != nil {
		_ = manager.Close()
		return nil, fmt.Errorf("open stats: %w", err)
	}
	if statsCollector != nil {
		apiServer.Stats = statsCollector
	}

	return &Service{
		handler:        apiServer.Handler(),
		manager:        manager,
		stats:          statsCollector,
		apiKey:         cfg.Key,
		defaultVersion: cfg.InitVersion,
	}, nil
}

func (s *Service) Handler() http.Handler {
	if s == nil {
		return http.NotFoundHandler()
	}
	return s.handler
}

func (s *Service) APIKey() string {
	if s == nil {
		return ""
	}
	return s.apiKey
}

func (s *Service) DefaultVersion() string {
	if s == nil {
		return ""
	}
	return s.defaultVersion
}

func (s *Service) RecordQrapiRequest(route, method string, status, code int, elapsed time.Duration, values map[string]string, occurredAt time.Time) {
	if s == nil || s.stats == nil || !s.stats.Enabled() {
		return
	}
	if isHealthRoute(route) && !s.stats.IncludeHealth() {
		return
	}
	uin, hasUIN := qrapiUINValue(values)
	elapsedMS := elapsed.Milliseconds()
	if elapsedMS <= 0 {
		elapsedMS = 1
	}
	s.stats.Record(stats.Record{
		Route:      route,
		Cmd:        qrapiCmdValue(values),
		Method:     method,
		Status:     status,
		Code:       code,
		ElapsedMS:  elapsedMS,
		UIN:        uin,
		Version:    strings.TrimSpace(values["version"]),
		HasUser:    hasUIN,
		OccurredAt: occurredAt,
	})
}

func qrapiCmdValue(values map[string]string) string {
	for _, key := range []string{"cmd", "command", "Cmd", "COMMAND"} {
		if value := strings.TrimSpace(values[key]); value != "" {
			return value
		}
	}
	return ""
}

func isHealthRoute(route string) bool {
	route = strings.TrimSpace(route)
	return route == "/health" || strings.HasSuffix(route, "/health")
}

func qrapiUINValue(values map[string]string) (int64, bool) {
	for _, key := range []string{"uin", "UIN", "user_id", "userId", "userID", "account", "qq"} {
		raw := strings.TrimSpace(values[key])
		if raw == "" {
			continue
		}
		uin, err := strconv.ParseInt(raw, 10, 64)
		if err == nil {
			return uin, true
		}
	}
	return 0, false
}

func (s *Service) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	var err error
	if s.stats != nil {
		err = s.stats.Close(ctx)
	}
	if s.manager != nil {
		if closeErr := s.manager.Close(); err == nil {
			err = closeErr
		}
	}
	return err
}
