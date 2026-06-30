package pow

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/emulator"

	"qsign/internal/config"
)

type Options struct {
	RepoRoot  string
	Config    *config.Config
	Engine    string
	Verbose   bool
	AssetRoot string
}

type Service struct {
	Emu    *emulator.Emulator
	Module *emulator.Module

	mu     sync.Mutex
	closed bool
}

const (
	ClientPowNativeGetPow      = "Java_oicq_wlogin_1sdk_pow_ClientPow_nativeGetPow"
	ClientPowNativeGetTestData = "Java_oicq_wlogin_1sdk_pow_ClientPow_nativeGetTestData"
	ClientPowNativeToString    = "Java_oicq_wlogin_1sdk_pow_ClientPow_nativeToString"
	NativePowGenPow            = "Java_oicq_wlogin_1sdk_tools_NativePow_genPow"
	NativePowGetPow            = "Java_oicq_wlogin_1sdk_tools_NativePow_getPow"
	NativePowTestPow           = "Java_oicq_wlogin_1sdk_tools_NativePow_testPow"
	NativePowVerifyPow         = "Java_oicq_wlogin_1sdk_tools_NativePow_verifyPow"
)

var RequiredSymbols = []string{
	ClientPowNativeGetPow,
	ClientPowNativeGetTestData,
	ClientPowNativeToString,
	NativePowGenPow,
	NativePowGetPow,
	NativePowTestPow,
	NativePowVerifyPow,
}

func New(ctx context.Context, opts Options) (*Service, error) {
	if opts.Config == nil {
		return nil, fmt.Errorf("pow config is required")
	}
	if opts.RepoRoot == "" {
		opts.RepoRoot = ".."
	}
	if opts.AssetRoot == "" {
		opts.AssetRoot = filepath.Join(opts.RepoRoot, "gonidbg", "assets")
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	emu, err := emulator.New(emulator.Config{
		AssetRoot:   opts.AssetRoot,
		Engine:      opts.Engine,
		ProcessName: "",
		Verbose:     opts.Verbose,
	})
	if err != nil {
		return nil, err
	}
	libPath := LibraryPath(opts.RepoRoot, opts.Config)
	module, err := emu.LoadLibrary(libPath)
	if err != nil {
		if !missingLibrary(err) {
			_ = emu.Close()
			return nil, err
		}
	}
	return &Service{Emu: emu, Module: module}, nil
}

func missingLibrary(err error) bool {
	return errors.Is(err, os.ErrNotExist)
}

func LibraryPath(repoRoot string, cfg *config.Config) string {
	if repoRoot == "" {
		repoRoot = ".."
	}
	commonFiles := "library/common"
	if cfg != nil && cfg.CommonFiles != "" {
		commonFiles = cfg.CommonFiles
	}
	return filepath.Join(repoRoot, "KQUnidbg", "qsign", commonFiles, "libpow.so")
}

func (s *Service) AvailableSymbols() []string {
	if s == nil || s.Module == nil || s.Module.Img == nil {
		return nil
	}
	out := make([]string, 0, len(s.Module.Img.Exports))
	for symbol := range s.Module.Img.Exports {
		out = append(out, symbol)
	}
	sort.Strings(out)
	return out
}

func (s *Service) HasSymbol(symbol string) bool {
	if s == nil || s.Module == nil || s.Module.Img == nil {
		return false
	}
	_, ok := s.Module.Img.Exports[symbol]
	return ok
}

func (s *Service) MissingSymbols(symbols ...string) []string {
	if len(symbols) == 0 {
		symbols = RequiredSymbols
	}
	var missing []string
	for _, symbol := range symbols {
		if !s.HasSymbol(symbol) {
			missing = append(missing, symbol)
		}
	}
	return missing
}

func (s *Service) CheckRequiredSymbols(symbols ...string) error {
	missing := s.MissingSymbols(symbols...)
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("pow missing JNI exports: %s", strings.Join(missing, ", "))
}

func (s *Service) RunTask(ctx context.Context, fn func(*emulator.Emulator, *emulator.Module) error) error {
	if s == nil {
		return fmt.Errorf("pow service is nil")
	}
	if fn == nil {
		return fmt.Errorf("pow task is nil")
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("pow service is closed")
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	return fn(s.Emu, s.Module)
}

func (s *Service) CallSymbol(ctx context.Context, symbol string, receiver dvm.Ref, args ...emulator.JavaArg) (uint64, error) {
	var ret uint64
	err := s.RunTask(ctx, func(emu *emulator.Emulator, _ *emulator.Module) error {
		var err error
		ret, err = emu.CallJNISymbol(symbol, uint64(receiver), args...)
		return err
	})
	return ret, err
}

func (s *Service) CallClientPow(ctx context.Context, symbol string, args ...emulator.JavaArg) (uint64, error) {
	return s.CallSymbol(ctx, symbol, 0, args...)
}

func (s *Service) CallNativePow(ctx context.Context, symbol string, args ...emulator.JavaArg) (uint64, error) {
	return s.CallSymbol(ctx, symbol, 0, args...)
}

func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.Emu == nil {
		return nil
	}
	return s.Emu.Close()
}
