package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"qsign/internal/libserver"
)

func main() {
	defaultConfig := filepath.Join("..", "qsign", "config.json")
	configPath := flag.String("config", defaultConfig, "path to qsign config.json")
	repoRoot := flag.String("repo-root", "..", "repository root used to resolve qsign library paths")
	addr := flag.String("addr", "", "listen address, default config server host:port")
	engine := flag.String("engine", "unicorn", "emulation engine: unicorn, dynarmic, hypervisor, or kvm (Linux ARM64; requires a kvm build)")
	flag.Parse()

	inst, err := libserver.Start(libserver.Options{
		ConfigPath: *configPath,
		RepoRoot:   *repoRoot,
		Addr:       *addr,
		Engine:     *engine,
	})
	if err != nil {
		log.Fatalf("start qsign server: %v", err)
	}
	log.Printf("qsign server listening on %s", inst.Addr())

	errCh := make(chan error, 1)
	go func() {
		errCh <- inst.Wait()
	}()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case err := <-errCh:
		if err != nil {
			log.Fatalf("serve: %v", err)
		}
	case <-ctx.Done():
		stop()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := inst.Stop(shutdownCtx); err != nil {
			log.Fatalf("stop qsign server: %v", err)
		}
	}
}
