// Command qsign-bench measures post-warmup getSign latency on a single session.
//
// It creates one session via the normal session manager (which performs the
// FEKit warmup), then issues N signing requests and reports per-call timing.
// The measured span is exactly what session.Sign records as ElapsedMS, so the
// numbers are comparable to the last_elapsed_ms field the server exposes.
//
// Usage:
//
//	QSIGN_ENGINE=unicorn qsign-bench [-n runs] [-warmup k] [configPath]
package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime/pprof"
	"sort"
	"strings"
	"time"

	"qsign/internal/config"
	"qsign/internal/profile"
	"qsign/internal/session"
)

func main() {
	runs := flag.Int("n", 20, "timed sign requests")
	warmup := flag.Int("warmup", 3, "warmup sign requests excluded from stats")
	version := flag.String("version", "", "QQ version override")
	configPath := flag.String("config", filepath.Join("..", "qsign", "config.json"), "config path")
	cpuProfile := flag.String("cpuprofile", "", "write CPU profile to this path")
	flag.Parse()

	if *cpuProfile != "" {
		f, err := os.Create(*cpuProfile)
		if err != nil {
			fail("create profile: %v", err)
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			fail("start profile: %v", err)
		}
		defer func() {
			pprof.StopCPUProfile()
			_ = f.Close()
			fmt.Fprintf(os.Stderr, "cpu profile written: %s\n", *cpuProfile)
		}()
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fail("load config: %v", err)
	}
	ver := strings.TrimSpace(*version)
	if ver == "" {
		ver = strings.TrimSpace(os.Getenv("QSIGN_VERSION"))
	}
	if ver == "" {
		ver = profile.DefaultQSignVersion
	}
	protocol, err := cfg.MustProtocol(ver)
	if err != nil {
		fail("select protocol %q: %v", ver, err)
	}
	engine := strings.TrimSpace(os.Getenv("QSIGN_ENGINE"))
	if engine == "" {
		engine = "unicorn"
	}

	defaults := profile.DefaultSmokeInputProfile()
	envData := envDataFor(defaults, protocol)

	manager, err := session.NewManager(session.ManagerOptions{
		RepoRoot: "..",
		Config:   cfg,
		Engine:   engine,
	})
	if err != nil {
		fail("create manager: %v", err)
	}
	defer manager.Close()

	fmt.Printf("engine=%s version=%s warmup=%d runs=%d\n", engine, protocol.Version, *warmup, *runs)

	createStart := time.Now()
	sess, err := manager.Fetch(context.Background(), envData, protocol.Version)
	if err != nil {
		fail("create session: %v", err)
	}
	createMS := time.Since(createStart).Milliseconds()
	fmt.Printf("session create (incl. FEKit warmup): %d ms\n", createMS)

	req, err := signRequest(defaults, protocol)
	if err != nil {
		fail("build request: %v", err)
	}

	ctx := context.Background()
	for i := 0; i < *warmup; i++ {
		start := time.Now()
		if _, err := sess.Sign(ctx, req); err != nil {
			fail("warmup sign %d: %v", i+1, err)
		}
		fmt.Printf("warmup[%d] %d ms\n", i+1, time.Since(start).Milliseconds())
	}

	samples := make([]int64, 0, *runs)
	for i := 0; i < *runs; i++ {
		start := time.Now()
		result, err := sess.Sign(ctx, req)
		if err != nil {
			fail("sign %d: %v", i+1, err)
		}
		ms := time.Since(start).Milliseconds()
		samples = append(samples, ms)
		fmt.Printf("run[%02d] %d ms  sign=%s\n", i+1, ms, hex.EncodeToString(result.Sign))
	}

	if len(samples) == 0 {
		fmt.Println("no samples")
		return
	}
	sorted := append([]int64(nil), samples...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	var total int64
	for _, v := range samples {
		total += v
	}
	fmt.Printf("\n== post-warmup getSign latency (n=%d) ==\n", len(samples))
	fmt.Printf("min %d ms | p50 %d ms | p90 %d ms | max %d ms | mean %.1f ms\n",
		sorted[0], percentile(sorted, 50), percentile(sorted, 90), sorted[len(sorted)-1],
		float64(total)/float64(len(samples)))
}

func percentile(sorted []int64, p int) int64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := (p*len(sorted) + 99) / 100
	if idx < 1 {
		idx = 1
	}
	if idx > len(sorted) {
		idx = len(sorted)
	}
	return sorted[idx-1]
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
