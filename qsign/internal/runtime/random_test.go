package runtime

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sisi0318/gonidbg/dvm"

	"qsign/internal/config"
	"qsign/internal/env"
)

func TestDeterministicRandomSeed(t *testing.T) {
	first := deterministicRandom(32, "seed-a", 0)
	second := deterministicRandom(32, "seed-a", 0)
	third := deterministicRandom(32, "seed-b", 0)
	fourth := deterministicRandom(32, "seed-a", 32)

	if string(first) != string(second) {
		t.Fatal("expected same seed to produce stable random bytes")
	}
	if string(first) == string(third) {
		t.Fatal("expected different seeds to produce different random bytes")
	}
	if string(first) == string(fourth) {
		t.Fatal("expected different offsets to produce different random bytes")
	}
	if got := len(first); got != 32 {
		t.Fatalf("len = %d", got)
	}
}

func TestRandomBytesUsesCryptoRandomWithoutSeed(t *testing.T) {
	first, firstPinned := randomBytes(32, "", 0)
	second, secondPinned := randomBytes(32, "", 0)

	if firstPinned || secondPinned {
		t.Fatal("expected empty seed to use unpinned random bytes")
	}
	if string(first) == string(second) {
		t.Fatal("expected unseeded random bytes to vary")
	}
}

func TestRandomBytesCanBePinnedWithSeed(t *testing.T) {
	first, firstPinned := randomBytes(32, "seed-a", 0)
	second, secondPinned := randomBytes(32, "seed-a", 0)

	if !firstPinned || !secondPinned {
		t.Fatal("expected explicit seed to pin random bytes")
	}
	if string(first) != string(second) {
		t.Fatal("expected same seed and offset to be stable")
	}
}

func TestFileResolverTracksRandomRead(t *testing.T) {
	var reads []RandomRead
	resolver := FileResolver(FileResolverOptions{Env: envDataForTest(), RandomSeed: "seed-a"}, func(read RandomRead) {
		reads = append(reads, read)
	})
	data, ok, err := resolver("/dev/urandom")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected /dev/urandom to resolve")
	}
	if len(data) != 8192 {
		t.Fatalf("random data len = %d", len(data))
	}
	if len(reads) != 1 {
		t.Fatalf("random reads = %d", len(reads))
	}
	if reads[0].Path != "/dev/urandom" || reads[0].Seed != "seed-a" || !reads[0].Pinned || reads[0].Size != 8192 {
		t.Fatalf("unexpected random read: %+v", reads[0])
	}
	if reads[0].Offset != 0 {
		t.Fatalf("offset = %d", reads[0].Offset)
	}
	if reads[0].SHA256 == "" || reads[0].Prefix == "" {
		t.Fatalf("expected random read digest and prefix: %+v", reads[0])
	}
}

func TestFileResolverUsesUnpinnedUrandomByDefault(t *testing.T) {
	var reads []RandomRead
	resolver := FileResolver(FileResolverOptions{Env: envDataForTest()}, func(read RandomRead) {
		reads = append(reads, read)
	})
	first, ok, err := resolver("/dev/urandom")
	if err != nil || !ok {
		t.Fatalf("first /dev/urandom ok=%v err=%v", ok, err)
	}
	second, ok, err := resolver("/dev/urandom")
	if err != nil || !ok {
		t.Fatalf("second /dev/urandom ok=%v err=%v", ok, err)
	}
	if string(first[:32]) == string(second[:32]) {
		t.Fatal("expected default /dev/urandom reads to vary")
	}
	if len(reads) != 2 {
		t.Fatalf("random reads = %d", len(reads))
	}
	if reads[0].Seed != "" || reads[0].Pinned || reads[1].Pinned {
		t.Fatalf("expected unpinned random reads: %+v", reads)
	}
}

func TestFileResolverDoesNotPromoteDevRandom(t *testing.T) {
	var reads []RandomRead
	resolver := FileResolver(FileResolverOptions{Env: envDataForTest(), RandomSeed: "seed-a"}, func(read RandomRead) {
		reads = append(reads, read)
	})
	data, ok, err := resolver("/dev/random")
	if data != nil || ok || err != nil {
		t.Fatalf("/dev/random data=%v ok=%v err=%v, want unresolved", data, ok, err)
	}
	if len(reads) != 0 {
		t.Fatalf("unexpected random reads: %+v", reads)
	}
}

func TestStoreEstDataCopiesIntoGlobal(t *testing.T) {
	rt := NewSkeleton(envDataForTest())
	data := []byte{0x01, 0x02, 0x03}
	rt.storeEstData(data)
	data[0] = 0xff
	value, ok := rt.Global.Get("est_data")
	if !ok {
		t.Fatal("expected est_data global")
	}
	got, ok := value.([]byte)
	if !ok {
		t.Fatalf("est_data type = %T", value)
	}
	if len(got) != 3 || got[0] != 0x01 || got[1] != 0x02 || got[2] != 0x03 {
		t.Fatalf("est_data = %x", got)
	}
	estInfo, err := rt.EstInfo()
	if err != nil {
		t.Fatal(err)
	}
	if want := base64.StdEncoding.EncodeToString(got); estInfo != want {
		t.Fatalf("EstInfo = %q, want %q", estInfo, want)
	}
}

func TestEstInfoFallbackEmptyAndObjectBytes(t *testing.T) {
	rt := NewSkeleton(envDataForTest())
	if got, err := rt.EstInfo(); err != nil || got != "e_null" {
		t.Fatalf("empty EstInfo = %q err=%v, want e_null", got, err)
	}
	rt.Global.Set("est_data", &dvm.Object{Class: nil, Value: []byte{0xff, 0x00}})
	got, err := rt.EstInfo()
	if err != nil {
		t.Fatal(err)
	}
	if got != "/wA=" {
		t.Fatalf("object EstInfo = %q", got)
	}
}

func TestClassLookupListsMatchKotlinPackageStrategy(t *testing.T) {
	allow, deny := classLookupLists("com.tencent.mobileqq")
	if len(allow) == 0 || len(deny) != 0 {
		t.Fatalf("mobileqq class strategy allow=%d deny=%d", len(allow), len(deny))
	}
	if !containsString(allow, "com/tencent/mobileqq/dt/Dtn") {
		t.Fatalf("mobileqq allow-list missing Dtn: %v", allow)
	}

	allow, deny = classLookupLists("com.tencent.tim")
	if len(allow) == 0 || len(deny) != 0 {
		t.Fatalf("tim class strategy allow=%d deny=%d", len(allow), len(deny))
	}

	allow, deny = classLookupLists("com.example.app")
	if len(allow) != 0 {
		t.Fatalf("alternate package allow-list = %v, want none", allow)
	}
	for _, name := range []string{"com/tencent/mobileqq/dt/Dc", "com/tencent/mobileqq/dt/Dte"} {
		if !containsString(deny, name) {
			t.Fatalf("alternate package deny-list missing %s: %v", name, deny)
		}
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestFileResolverRandomReadsAdvance(t *testing.T) {
	var reads []RandomRead
	resolver := FileResolver(FileResolverOptions{Env: envDataForTest(), RandomSeed: "seed-a"}, func(read RandomRead) {
		reads = append(reads, read)
	})
	first, ok, err := resolver("/dev/urandom")
	if err != nil || !ok {
		t.Fatalf("first random resolve ok=%v err=%v", ok, err)
	}
	second, ok, err := resolver("/dev/urandom")
	if err != nil || !ok {
		t.Fatalf("second random resolve ok=%v err=%v", ok, err)
	}
	if string(first[:32]) == string(second[:32]) {
		t.Fatal("expected sequential random reads to advance")
	}
	if len(reads) != 2 {
		t.Fatalf("random reads = %d", len(reads))
	}
	if reads[1].Offset != uint64(len(first)) {
		t.Fatalf("second offset = %d", reads[1].Offset)
	}
}

func TestFileResolverMigratedKotlinContentPaths(t *testing.T) {
	resolver := FileResolver(FileResolverOptions{Env: envDataForTest()}, nil)
	cases := map[string]string{
		"/proc/sys/kernel/random/boot_id": "64c3a6bf-137c-4736-aaf0-c9686ab91c3f",
		"/proc/self/attr/prev":            "u:r:untrusted_app_30:s0:c15,c257,c512,c768",
		"/proc/self/status":               "Uid:\t10281\t10281\t10281\t10281",
		"/proc/stat":                      "btime 1686854207",
		"/proc/self/cmdline":              "com.tencent.mobileqq:MSF",
		"/proc/28859/cmdline":             "com.tencent.mobileqq:MSF",
		"/proc/stat/cmdline":              "com.tencent.mobileqq:MSF",
		"/tmp/star_est.xml":               "NS23gm77vjYiyYK554L4aY0SYG5Xgjje",
		"/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq": "1804800",
		"/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_min_freq": "300000",
		"/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq": "1670400",
	}
	for path, wantContains := range cases {
		data, ok, err := resolver(path)
		if err != nil || !ok {
			t.Fatalf("%s ok=%v err=%v", path, ok, err)
		}
		if !strings.Contains(string(data), wantContains) {
			t.Fatalf("%s = %q, want contains %q", path, data, wantContains)
		}
	}
}

func TestFileResolverMigratedKotlinNullFiles(t *testing.T) {
	resolver := FileResolver(FileResolverOptions{Env: envDataForTest()}, nil)
	for _, path := range []string{"stdin", "stdout", "stderr", "/dev/pmsg0"} {
		data, ok, err := resolver(path)
		if err != nil || !ok || len(data) != 0 {
			t.Fatalf("%s len=%d ok=%v err=%v", path, len(data), ok, err)
		}
	}
}

func TestFileResolverTIMCmdline(t *testing.T) {
	resolver := FileResolver(FileResolverOptions{Env: env.Data{Protocol: config.Protocol{PackageName: "com.tencent.tim"}}}, nil)
	data, ok, err := resolver("/proc/self/cmdline")
	if err != nil || !ok {
		t.Fatalf("cmdline ok=%v err=%v", ok, err)
	}
	if got := string(data); got != "com.tencent.tim" {
		t.Fatalf("cmdline = %q", got)
	}
}

func TestFileResolverMigratedKotlinFailurePaths(t *testing.T) {
	resolver := FileResolver(FileResolverOptions{Env: envDataForTest()}, nil)
	cases := map[string]string{
		"/data/data":                "errno 13",
		"v":                         "errno 2",
		"/system/bin/su":            "errno 2",
		"/system/xbin/busybox":      "errno 2",
		"/sbin/.magisk/mirror/su":   "errno 2",
		"/system/lib/libhoudini.so": "errno 2",
		"/data/user/0":              "errno 13",
		"/data/user/999":            "errno 13",
		"/data/user/10":             "errno 2",
	}
	for path, wantErr := range cases {
		data, ok, err := resolver(path)
		if !ok || err == nil || data != nil {
			t.Fatalf("%s data=%v ok=%v err=%v", path, data, ok, err)
		}
		if !strings.Contains(err.Error(), wantErr) {
			t.Fatalf("%s err=%v, want contains %q", path, err, wantErr)
		}
	}
}

func TestFileResolverMigratedKotlinQSecDataFiles(t *testing.T) {
	resolver := FileResolver(FileResolverOptions{Env: envDataForTest()}, nil)
	for _, path := range []string{"/tmp/system_android_l2", "/data/local/tmp/android_lq.bin"} {
		data, ok, err := resolver(path)
		if err != nil || !ok {
			t.Fatalf("%s ok=%v err=%v", path, ok, err)
		}
		if len(data) != 65 || data[0] != 0x61 || data[len(data)-1] != 0xaa {
			t.Fatalf("%s data = %x", path, data)
		}
	}
}

func TestFileResolverDataUserPathsFailBeforeEmptyReadableFallback(t *testing.T) {
	resolver := FileResolver(FileResolverOptions{Env: envDataForTest()}, nil)
	for _, path := range []string{
		"/data/user/0/com.tencent.mobileqq/files",
		"/data/user/0/com.tencent.mobileqq/files/5463306EE50FE3AA",
		"/data/user/0/com.tencent.mobileqq/files/5463306EE50FE3AA/6FAcBa17D93747A5",
	} {
		data, ok, err := resolver(path)
		if !ok || err == nil || len(data) != 0 {
			t.Fatalf("%s len=%d ok=%v err=%v", path, len(data), ok, err)
		}
		if !strings.Contains(err.Error(), "errno 2") {
			t.Fatalf("%s err=%v, want ENOENT", path, err)
		}
	}
}

func TestFileResolverKeepsUrandomReadableForGoStartup(t *testing.T) {
	resolver := FileResolver(FileResolverOptions{Env: envDataForTest()}, nil)
	data, ok, err := resolver("/dev/urandom")
	if err != nil || !ok || len(data) == 0 {
		t.Fatalf("/dev/urandom len=%d ok=%v err=%v", len(data), ok, err)
	}
}

func TestFileResolverCanLetUrandomFallThroughToDriver(t *testing.T) {
	resolver := FileResolver(FileResolverOptions{Env: envDataForTest(), UrandomFallback: true}, nil)
	data, ok, err := resolver("/dev/urandom")
	if data != nil || ok || err != nil {
		t.Fatalf("/dev/urandom data=%v ok=%v err=%v, want unresolved fallback", data, ok, err)
	}
}

func TestFileResolverKeepsUrandomGoHandledWhenFallbackDisabled(t *testing.T) {
	var reads []RandomRead
	resolver := FileResolver(FileResolverOptions{
		Env:             envDataForTest(),
		RandomSeed:      "seed-a",
		UrandomFallback: false,
	}, func(read RandomRead) {
		reads = append(reads, read)
	})
	data, ok, err := resolver("/dev/urandom")
	if err != nil || !ok {
		t.Fatalf("/dev/urandom ok=%v err=%v", ok, err)
	}
	if len(data) != 8192 {
		t.Fatalf("/dev/urandom len=%d", len(data))
	}
	if len(reads) != 1 {
		t.Fatalf("random reads = %d", len(reads))
	}
}

func TestFileResolverCanBlockUrandomWhenConfigured(t *testing.T) {
	resolver := FileResolver(FileResolverOptions{
		Env:            envDataForTest(),
		AllowUrandom:   func() bool { return false },
		UrandomErrno:   2,
		UrandomErrPath: "/dev/urandom",
	}, nil)
	data, ok, err := resolver("/dev/urandom")
	if data != nil || !ok || err == nil {
		t.Fatalf("/dev/urandom data=%v ok=%v err=%v, want ENOENT", data, ok, err)
	}
	if !strings.Contains(err.Error(), "errno 2") {
		t.Fatalf("/dev/urandom err=%v, want errno 2", err)
	}
}

func TestPackageResourcePathReturnDoesNotDisableUrandom(t *testing.T) {
	opts := Options{
		Config:     &config.Config{},
		Protocol:   config.Protocol{Path: "library/9.1.16", Version: "9.1.16", Code: "8032", PackageName: "com.tencent.mobileqq"},
		Env:        envDataForTest(),
		RepoRoot:   t.TempDir(),
		RandomSeed: "seed-a",
	}
	global := NewGlobalStore()
	var startupRandomAllowed atomic.Bool
	startupRandomAllowed.Store(true)
	state := newQSecJniState(opts, global, &startupRandomAllowed)
	state.OnObjectReturn(
		"android/content/Context->getPackageResourcePath()Ljava/lang/String;",
		&dvm.Object{Class: nil, Value: "/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/com.tencent.mobileqq-xJKJPVp9lorkCgR_w5zhyA==/base.apk"},
	)
	if !startupRandomAllowed.Load() {
		t.Fatal("package resource path must not disable /dev/urandom")
	}
}

func TestDirResolverMigratedKotlinDirectories(t *testing.T) {
	resolver := DirResolver(envDataForTest())
	cases := map[string][]string{
		"/dev/__properties__":             {"properties_serial"},
		"/system/lib":                     {"libhwui.so"},
		"/data/data/com.tencent.mobileqq": {"files", "shared_prefs", "cache", "code_cache"},
		"/sdcard/Android":                 {"data", "obb"},
		"/sdcard/Android/":                {"data", "obb"},
		"/proc":                           {"28859"},
	}
	for path, wantNames := range cases {
		entries, ok, err := resolver(path)
		if err != nil || !ok {
			t.Fatalf("%s ok=%v err=%v", path, ok, err)
		}
		if len(entries) != len(wantNames) {
			t.Fatalf("%s entries = %+v", path, entries)
		}
		for i, want := range wantNames {
			if entries[i].Name != want {
				t.Fatalf("%s entry %d = %q, want %q", path, i, entries[i].Name, want)
			}
		}
	}
}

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
