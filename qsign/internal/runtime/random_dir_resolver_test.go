package runtime

import (
	"os"
	"path/filepath"
	"qsign/internal/config"
	"qsign/internal/env"
	"strings"
	"testing"
)

func TestDirResolverNativeLibraryDirMatchesKotlinFileResolver(t *testing.T) {
	envData := envDataForTest()
	resolver := DirResolver(envData)

	entries, ok, err := resolver("/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/" + envData.PackageName() + "-xJKJPVp9lorkCgR_w5zhyA==/lib/arm64")
	if err != nil || !ok {
		t.Fatalf("native library dir ok=%v err=%v", ok, err)
	}
	if len(entries) != 173 {
		t.Fatalf("native library dir entries len=%d want 173", len(entries))
	}

	wantFiles := map[string]bool{
		"libfekit.so":  false,
		"libwtecdh.so": false,
		"libQSec.so":   false,
	}
	for _, entry := range entries {
		if _, want := wantFiles[entry.Name]; want {
			wantFiles[entry.Name] = true
			if entry.Dir {
				t.Fatalf("native library entry %q is marked as directory", entry.Name)
			}
		}
	}
	for name, found := range wantFiles {
		if !found {
			t.Fatalf("native library dir missing %q", name)
		}
	}
}

func TestFileResolverRealFileMappings(t *testing.T) {
	root := t.TempDir()
	common := filepath.Join(root, "qsign", "library", "common")
	versionDir := filepath.Join(root, "qsign", "library", "9.1.16")
	if err := os.MkdirAll(common, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(versionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		filepath.Join(common, "dummy.apk"):       []byte("apk"),
		filepath.Join(common, "libc.so"):         []byte("libc"),
		filepath.Join(common, "sh"):              []byte("shell"),
		filepath.Join(common, "ls"):              []byte("list"),
		filepath.Join(versionDir, "libfekit.so"): []byte("fekit"),
	}
	for path, data := range files {
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{CommonFiles: "library/common"}
	protocol := config.Protocol{Path: "library/9.1.16", PackageName: "com.tencent.mobileqq"}
	resolver := FileResolver(FileResolverOptions{Env: env.Data{Protocol: protocol}, RepoRoot: root, Config: cfg, Protocol: protocol}, nil)
	cases := map[string]string{
		"/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/com.tencent.mobileqq-xJKJPVp9lorkCgR_w5zhyA==/base.apk":              "apk",
		"/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/com.tencent.mobileqq-xJKJPVp9lorkCgR_w5zhyA==/lib/arm64/libfekit.so": "fekit",
		"/system/lib/libc.so": "libc",
		"/system/bin/sh":      "shell",
		"/system/bin/ls":      "list",
	}
	for guest, want := range cases {
		data, ok, err := resolver(guest)
		if err != nil || !ok || string(data) != want {
			t.Fatalf("%s = %q ok=%v err=%v, want %q", guest, data, ok, err, want)
		}
	}
	data, ok, err := resolver("/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/com.tencent.mobileqq-xJKJPVp9lorkCgR_w5zhyA==/lib/arm64/libwtecdh.so")
	if err != nil || !ok || !strings.HasPrefix(string(data), "\x7fELF") {
		t.Fatalf("libwtecdh fallback = %x ok=%v err=%v", data, ok, err)
	}
}

func TestFileResolverMissingAPKMatchesKotlinENOENT(t *testing.T) {
	root := t.TempDir()
	common := filepath.Join(root, "qsign", "library", "common")
	if err := os.MkdirAll(common, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{CommonFiles: "library/common"}
	protocol := config.Protocol{Path: "library/9.1.16", PackageName: "com.tencent.mobileqq"}
	resolver := FileResolver(FileResolverOptions{Env: env.Data{Protocol: protocol}, RepoRoot: root, Config: cfg, Protocol: protocol}, nil)
	_, ok, err := resolver("/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/com.tencent.mobileqq-xJKJPVp9lorkCgR_w5zhyA==/base.apk")
	if !ok || err == nil || !strings.Contains(err.Error(), "errno 2") {
		t.Fatalf("missing base.apk ok=%v err=%v, want Kotlin ENOENT", ok, err)
	}
}

func TestFileResolverUnknownAppPathFallsThroughLikeKotlin(t *testing.T) {
	protocol := config.Protocol{Path: "library/9.1.16", PackageName: "com.tencent.mobileqq"}
	resolver := FileResolver(FileResolverOptions{Env: env.Data{Protocol: protocol}, RepoRoot: t.TempDir(), Protocol: protocol}, nil)
	data, ok, err := resolver("/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/com.tencent.mobileqq-xJKJPVp9lorkCgR_w5zhyA==/oat/arm64/base.odex")
	if data != nil || ok || err != nil {
		t.Fatalf("unknown app path data=%q ok=%v err=%v, want unresolved fallthrough", data, ok, err)
	}
}

func TestFileResolverAPKMappingUsesDefaultCommonFilesWithoutConfig(t *testing.T) {
	root := t.TempDir()
	common := filepath.Join(root, "qsign", "library", "common")
	if err := os.MkdirAll(common, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(common, "dummy.apk"), []byte("apk"), 0o644); err != nil {
		t.Fatal(err)
	}
	resolver := FileResolver(FileResolverOptions{Env: envDataForTest(), RepoRoot: root}, nil)
	data, ok, err := resolver("/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/com.tencent.mobileqq-xJKJPVp9lorkCgR_w5zhyA==/base.apk")
	if err != nil || !ok || string(data) != "apk" {
		t.Fatalf("base.apk without config = %q ok=%v err=%v, want dummy.apk", data, ok, err)
	}
}

func TestFileResolverFekitMappingUsesCoreLibraryPathWithoutConfig(t *testing.T) {
	root := t.TempDir()
	core := filepath.Join(root, "qsign", "library", "9.1.16")
	if err := os.MkdirAll(core, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(core, "libfekit.so"), []byte("fekit"), 0o644); err != nil {
		t.Fatal(err)
	}
	protocol := config.Protocol{Path: "library/9.1.16", PackageName: "com.tencent.mobileqq"}
	resolver := FileResolver(FileResolverOptions{Env: env.Data{Protocol: protocol}, RepoRoot: root}, nil)
	data, ok, err := resolver("/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/com.tencent.mobileqq-xJKJPVp9lorkCgR_w5zhyA==/lib/arm64/libfekit.so")
	if err != nil || !ok || string(data) != "fekit" {
		t.Fatalf("libfekit without config = %q ok=%v err=%v, want core library file", data, ok, err)
	}
}

func TestFileResolverKotlinMapsFixture(t *testing.T) {
	root := t.TempDir()
	mapsDir := filepath.Join(root, "qsign", "internal", "runtime", "testdata")
	if err := os.MkdirAll(mapsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	content := `package org.open.kqunidbg.unidbg.env.files

fun fetchMaps(): ByteArray {
    return """
        1000-2000 r--p 00000000 00:00 0 /system/lib64/libc.so
        2000-3000 rw-p 00000000 00:00 0 [stack]
    """.trimIndent().toByteArray()
}`
	if err := os.WriteFile(filepath.Join(mapsDir, "maps.kt"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	resolver := FileResolver(FileResolverOptions{Env: envDataForTest(), RepoRoot: root}, nil)
	data, ok, err := resolver("/proc/self/maps")
	if err != nil || !ok {
		t.Fatalf("maps ok=%v err=%v", ok, err)
	}
	got := string(data)
	if !strings.Contains(got, "/system/lib64/libc.so") || !strings.Contains(got, "[stack]") {
		t.Fatalf("maps = %q", got)
	}
	if strings.Contains(got, "        1000") {
		t.Fatalf("maps should be trim-indented: %q", got)
	}
}

func TestFileResolverKotlinMapsFixtureMissingFallsThrough(t *testing.T) {
	resolver := FileResolver(FileResolverOptions{Env: envDataForTest(), RepoRoot: t.TempDir()}, nil)
	data, ok, err := resolver("/proc/self/maps")
	if err != nil || ok || data != nil {
		t.Fatalf("maps missing data=%v ok=%v err=%v", data, ok, err)
	}
}

func envDataForTest() env.Data {
	return env.Data{}
}

func TestMemcmpBytes(t *testing.T) {
	if got := memcmpBytes([]byte{1, 2, 3}, []byte{1, 2, 3}); got != 0 {
		t.Fatalf("equal memcmp = %d", got)
	}
	if got := memcmpBytes([]byte{1, 3}, []byte{1, 2}); got <= 0 {
		t.Fatalf("greater memcmp = %d", got)
	}
	if got := memcmpBytes([]byte{1, 2}, []byte{1, 3}); got >= 0 {
		t.Fatalf("less memcmp = %d", got)
	}
	if got := memcmpBytes([]byte{1, 2, 0}, []byte{1, 2}); got <= 0 {
		t.Fatalf("longer memcmp = %d", got)
	}
}

func TestNativeMinusOne(t *testing.T) {
	if got := nativeMinusOne(); got != ^uint64(0) {
		t.Fatalf("nativeMinusOne = %#x", got)
	}
}
