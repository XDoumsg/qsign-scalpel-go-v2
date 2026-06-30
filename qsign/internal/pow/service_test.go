package pow

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sisi0318/gonidbg/emulator"

	"qsign/internal/config"
)

func TestLibraryPathUsesCommonFiles(t *testing.T) {
	got := LibraryPath("/repo", &config.Config{CommonFiles: "library/common"})
	want := filepath.Join("/repo", "KQUnidbg", "qsign", "library", "common", "libpow.so")
	if got != want {
		t.Fatalf("path = %q, want %q", got, want)
	}
}

func TestMissingLibraryMatchesKotlinOptionalLoad(t *testing.T) {
	if !missingLibrary(fmt.Errorf("parse libpow.so: %w", os.ErrNotExist)) {
		t.Fatal("wrapped os.ErrNotExist should be treated as optional libpow absence")
	}
	if missingLibrary(fmt.Errorf("parse libpow.so: invalid ELF")) {
		t.Fatal("non-missing libpow errors should remain fatal")
	}
}

func TestRunTaskSerializesWork(t *testing.T) {
	service := &Service{}
	var running int32
	var maxRunning int32
	done := make(chan struct{}, 2)
	task := func(*emulator.Emulator, *emulator.Module) error {
		now := atomic.AddInt32(&running, 1)
		for {
			old := atomic.LoadInt32(&maxRunning)
			if now <= old || atomic.CompareAndSwapInt32(&maxRunning, old, now) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		atomic.AddInt32(&running, -1)
		done <- struct{}{}
		return nil
	}
	go func() { _ = service.RunTask(context.Background(), task) }()
	go func() { _ = service.RunTask(context.Background(), task) }()
	<-done
	<-done
	if maxRunning != 1 {
		t.Fatalf("max concurrent tasks = %d", maxRunning)
	}
}

func TestRunTaskHonorsClosedService(t *testing.T) {
	service := &Service{}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	err := service.RunTask(context.Background(), func(*emulator.Emulator, *emulator.Module) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("err = %v, want closed", err)
	}
}

func TestPowSymbols(t *testing.T) {
	for _, symbol := range RequiredSymbols {
		if symbol == "" {
			t.Fatal("empty symbol")
		}
	}
}

func TestSymbolAvailabilityHandlesNilService(t *testing.T) {
	var service *Service
	if service.AvailableSymbols() != nil {
		t.Fatal("expected nil symbols")
	}
	if service.HasSymbol(ClientPowNativeGetPow) {
		t.Fatal("expected missing symbol")
	}
	missing := service.MissingSymbols(ClientPowNativeGetPow)
	if len(missing) != 1 || missing[0] != ClientPowNativeGetPow {
		t.Fatalf("missing = %#v", missing)
	}
	if err := service.CheckRequiredSymbols(ClientPowNativeGetPow); err == nil || !strings.Contains(err.Error(), ClientPowNativeGetPow) {
		t.Fatalf("err = %v, want missing symbol", err)
	}
}

func TestCallSymbolHonorsClosedService(t *testing.T) {
	service := &Service{}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := service.CallSymbol(context.Background(), ClientPowNativeGetPow, 0)
	if err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("err = %v, want closed", err)
	}
}
