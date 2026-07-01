package qsignweb

import (
	"context"
	"fmt"
	"log"
	"net/http"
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
