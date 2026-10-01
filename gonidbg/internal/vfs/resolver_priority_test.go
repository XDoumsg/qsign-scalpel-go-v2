package vfs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestResolverPriorityReadAndExists(t *testing.T) {
	assetRoot := t.TempDir()
	asset := filepath.Join(assetRoot, "android", "sdk23", "lib64", "present.so")
	if err := os.MkdirAll(filepath.Dir(asset), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(asset, []byte("asset"), 0o644); err != nil {
		t.Fatal(err)
	}

	paths := []struct {
		name, guest, cleaned, content string
		exists                        bool
	}{
		{"synthetic", "/proc/self/./maps", "/proc/self/maps", "synthetic", true},
		{"existing asset", "/system/lib64/./present.so", "/system/lib64/present.so", "asset", true},
		{"missing asset", "/system/lib64/./missing.so", "/system/lib64/missing.so", "", false},
		{"unmapped", "/custom/./file", "/custom/file", "", false},
	}
	resolvers := []struct {
		name    string
		install bool
		handled bool
		content string
		err     error
	}{
		{name: "unset"},
		{name: "fallthrough", install: true},
		{name: "unhandled error", install: true, err: os.ErrPermission},
		{name: "supply", install: true, handled: true, content: "resolver"},
		{name: "empty file", install: true, handled: true},
		{name: "deny missing", install: true, handled: true, err: os.ErrNotExist},
		{name: "deny permission", install: true, handled: true, err: os.ErrPermission},
	}
	for _, p := range paths {
		for _, r := range resolvers {
			t.Run(p.name+"/"+r.name, func(t *testing.T) {
				v := New(assetRoot, 1, 0, "test")
				v.SetMaps("synthetic")
				calls := 0
				if r.install {
					v.SetFallback(func(guest string) ([]byte, bool, error) {
						calls++
						if guest != p.cleaned {
							t.Errorf("resolver path = %q, want %q", guest, p.cleaned)
						}
						return []byte(r.content), r.handled, r.err
					})
				}
				wantExists, wantContent := p.exists, p.content
				if r.handled {
					wantExists, wantContent = r.err == nil, r.content
				}
				if got := v.Exists(p.guest); got != wantExists {
					t.Errorf("Exists = %v, want %v", got, wantExists)
				}
				data, err := v.Read(p.guest)
				if (err == nil) != wantExists {
					t.Errorf("Read error = %v, want success %v", err, wantExists)
				}
				if r.handled && !errors.Is(err, r.err) {
					t.Errorf("Read error = %v, want resolver error %v", err, r.err)
				}
				if wantExists && string(data) != wantContent {
					t.Errorf("Read = %q, want %q", data, wantContent)
				}
				if r.install && calls != 2 {
					t.Errorf("resolver calls = %d, want one each for Exists and Read", calls)
				}
			})
		}
	}
}

func TestResolverPriorityDirectoryWins(t *testing.T) {
	v := New(t.TempDir(), 1, 0, "test")
	v.SetDirExists(func(guest string) bool { return guest == "/proc/self/maps" })
	v.SetFallback(func(guest string) ([]byte, bool, error) {
		t.Errorf("file resolver called for directory %q", guest)
		return nil, true, os.ErrNotExist
	})
	if !v.Exists("/proc/self/./maps") {
		t.Fatal("directory does not exist")
	}
	if data, err := v.Read("/proc/self/./maps"); err != nil || len(data) != 0 {
		t.Fatalf("Read directory = %q, %v; want empty content and no error", data, err)
	}
}

func TestExistsDoesNotGenerateSyntheticContent(t *testing.T) {
	v := New(t.TempDir(), 1, 0, "test")
	v.SetMapsGenerator(func() string {
		t.Fatal("Exists generated maps content")
		return ""
	})
	if !v.Exists("/proc/self/maps") {
		t.Fatal("synthetic maps do not exist")
	}
}
