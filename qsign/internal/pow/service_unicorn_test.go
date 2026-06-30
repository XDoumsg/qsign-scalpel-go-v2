//go:build unicorn

package pow

import (
	"context"
	"path/filepath"
	"testing"

	"qsign/internal/config"
)

func TestNewLoadsLibPow(t *testing.T) {
	repoRoot := filepath.Clean(filepath.Join("..", "..", ".."))
	cfg, err := config.Load(filepath.Join(repoRoot, "KQUnidbg", "qsign", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	service, err := New(context.Background(), Options{
		RepoRoot: repoRoot,
		Config:   cfg,
		Engine:   "unicorn",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	if service.Module == nil {
		t.Fatal("expected module")
	}
	if service.Module.Name != "libpow.so" {
		t.Fatalf("module name = %q", service.Module.Name)
	}
	if _, ok := service.Emu.Sym("Java_oicq_wlogin_1sdk_pow_ClientPow_nativeGetPow"); !ok {
		t.Fatal("nativeGetPow export not found")
	}
	if missing := service.MissingSymbols(); len(missing) != 0 {
		t.Fatalf("missing symbols = %#v", missing)
	}
}
