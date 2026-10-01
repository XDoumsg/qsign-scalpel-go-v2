package profile

import (
	"strconv"
	"testing"
)

func TestAndroidProperties(t *testing.T) {
	props := AndroidProperties()
	cases := map[string]string{
		"ro.build.id":                     "TKQ1.220905.001",
		"ro.product.device":               "mondrian",
		"ro.product.locale":               "zh-CN",
		"ro.build.date.utc":               "1673390476",
		"ro.build.user":                   "",
		"ro.build.version.security_patch": "",
		"gsm.version.baseband":            "MOLY.LR12A.R3.MP.V79.P10",
		"ro.boot.verifiedbootstate":       "green",
		"ro.soc.model":                    "SM8150",
		"ro.soc.id":                       "",
		"ro.product.model":                ReportModel,
	}
	for key, want := range cases {
		if got := props[key]; got != want {
			t.Fatalf("%s = %q, want %q", key, got, want)
		}
		if got := AndroidProperty(key); got != want {
			t.Fatalf("AndroidProperty(%s) = %q, want %q", key, got, want)
		}
		if got, ok := LookupAndroidProperty(key); !ok || got != want {
			t.Fatalf("LookupAndroidProperty(%s) = %q ok=%v, want %q", key, got, ok, want)
		}
	}
	if got, ok := LookupAndroidProperty("unexpected"); ok || got != "" {
		t.Fatalf("LookupAndroidProperty(unexpected) = %q ok=%v", got, ok)
	}
}

func TestDefaultDTCProfile(t *testing.T) {
	dtc := DefaultDTCProfile()
	if DefaultQSignVersion != "9.3.70" {
		t.Fatalf("DefaultQSignVersion = %q", DefaultQSignVersion)
	}
	if dtc.AppVersionName != DefaultQSignVersion || dtc.AppVersionCode != "8032" {
		t.Fatalf("app version = %s/%s", dtc.AppVersionName, dtc.AppVersionCode)
	}
	if dtc.AppInstallTime != "1673390476000" {
		t.Fatalf("install time = %q", dtc.AppInstallTime)
	}
	if got := DTCAppInstallTime(1673390476000); got != "1673390466000" {
		t.Fatalf("DTCAppInstallTime epoch = %q", got)
	}
	if got := DTCAppInstallTime(0); got != dtc.AppInstallTime {
		t.Fatalf("DTCAppInstallTime fallback = %q", got)
	}
	if dtc.Density != "1.3125" || dtc.FontDPI != "1.3125" || dtc.ScreenSize != "[800,1217]" {
		t.Fatalf("display = %+v", dtc)
	}
	if dtc.Storage != "137438953471" {
		t.Fatalf("storage = %q", dtc.Storage)
	}
	if dtc.IME != "com.netease.nemu_vinput.nemu/com.android.inputmethodcommon.SoftKeyboard" {
		t.Fatalf("IME = %q", dtc.IME)
	}
	if dtc.UID != strconv.Itoa(int(PackageUID)) {
		t.Fatalf("UID = %q", dtc.UID)
	}
	if dtc.BatteryCap != "" {
		t.Fatalf("BatteryCap = %q", dtc.BatteryCap)
	}
	if dtc.PluginInfo != "adb|1|[com.android.settings:无障碍功能菜单]|[]|0|-1" {
		t.Fatalf("PluginInfo = %q", dtc.PluginInfo)
	}
}

func TestQSecEstValue(t *testing.T) {
	p := QSecEstProfile{PackageName: "com.tencent.tim", Version: "3.5.2", Code: "345971138"}
	cases := map[int32]string{
		0:   "26",
		1:   "k1",
		23:  "8",
		25:  "0.0.12",
		26:  QSecSignatureMD5,
		28:  "com.tencent.tim",
		42:  "WiFi",
		43:  "com.tencent.tim",
		51:  "3.5.2",
		52:  "345971138",
		72:  "800,1217",
		77:  "34359738368",
		82:  "90721E0B3AAA7F77503B6ABEDD960C2E",
		86:  "abcdefghijklmnopqrstuvwxyzABCDEF",
		89:  "1673390476000",
		90:  "0",
		105: "0",
	}
	for id, want := range cases {
		got, ok := QSecEstValue(p, id)
		if !ok || got != want {
			t.Fatalf("QSecEstValue(%d) = %q ok=%v, want %q", id, got, ok, want)
		}
	}
	p.EpochMS = 1673390476123
	if got, ok := QSecEstValue(p, 89); !ok || got != "1673390476123" {
		t.Fatalf("QSecEstValue epoch time = %q ok=%v", got, ok)
	}
	p.RandomSeed = "seed-a"
	got75, ok := QSecEstValue(p, 75)
	if !ok {
		t.Fatal("QSecEstValue(75) missing")
	}
	value75, err := strconv.Atoi(got75)
	if err != nil || value75 < 0 || value75 > 500000 {
		t.Fatalf("QSecEstValue(75) = %q err=%v", got75, err)
	}
	got86, ok := QSecEstValue(p, 86)
	if !ok || len(got86) != 32 || !alphaNum(got86) {
		t.Fatalf("QSecEstValue(86) = %q ok=%v", got86, ok)
	}
	again75, _ := QSecEstValue(p, 75)
	again86, _ := QSecEstValue(p, 86)
	if got75 != again75 || got86 != again86 {
		t.Fatalf("seeded QSecEst values are not stable: %q/%q then %q/%q", got75, got86, again75, again86)
	}
	p.RandomSeed = "seed-b"
	other75, _ := QSecEstValue(p, 75)
	other86, _ := QSecEstValue(p, 86)
	if got75 == other75 && got86 == other86 {
		t.Fatalf("different seed produced identical QSecEst random values: %q %q", got75, got86)
	}
	p.RandomSeed = ""
	for _, id := range []int32{27, 31, 46, 47, 48, 49, 68, 78, 83, 87, 88} {
		got, ok := QSecEstValue(p, id)
		if !ok || got != "0" {
			t.Fatalf("QSecEstValue(%d) = %q ok=%v, want 0", id, got, ok)
		}
	}
	if got, ok := QSecEstValue(QSecEstProfile{}, 28); !ok || got != DefaultPackageName {
		t.Fatalf("QSecEstValue default package = %q ok=%v", got, ok)
	}
	if got, ok := QSecEstValue(p, 106); ok || got != "" {
		t.Fatalf("QSecEstValue unsupported = %q ok=%v", got, ok)
	}
}

func TestDeterministicUUID(t *testing.T) {
	got := DeterministicUUID("seed-a")
	again := DeterministicUUID("seed-a")
	other := DeterministicUUID("seed-b")
	if got != again {
		t.Fatalf("DeterministicUUID not stable: %q then %q", got, again)
	}
	if got == other {
		t.Fatalf("different seeds produced same UUID: %q", got)
	}
	if len(got) != 36 || got[14] != '4' || got[19] != '8' && got[19] != '9' && got[19] != 'a' && got[19] != 'b' {
		t.Fatalf("DeterministicUUID has invalid v4 shape: %q", got)
	}
}

func alphaNum(value string) bool {
	for _, ch := range value {
		if ch >= '0' && ch <= '9' {
			continue
		}
		if ch >= 'A' && ch <= 'Z' {
			continue
		}
		if ch >= 'a' && ch <= 'z' {
			continue
		}
		return false
	}
	return true
}

func TestSecProtocolProfileValues(t *testing.T) {
	if QSecSignatureMD5 != "90721E0B3A587F77503B6ABEDD960C2E" {
		t.Fatalf("QSecSignatureMD5 = %q", QSecSignatureMD5)
	}
	cases := map[string]int32{
		"3.5.1": 345546704,
		"3.5.2": 345971138,
	}
	for version, want := range cases {
		got, ok := SecProtocolAppCode(version)
		if !ok || got != want {
			t.Fatalf("SecProtocolAppCode(%s) = %d ok=%v, want %d", version, got, ok, want)
		}
	}
	if got, ok := SecProtocolAppCode("9.1.16"); ok || got != 0 {
		t.Fatalf("SecProtocolAppCode unsupported = %d ok=%v", got, ok)
	}
}

func TestDefaultSmokeInputProfile(t *testing.T) {
	smoke := DefaultSmokeInputProfile()
	if smoke.UIN != 10086 || smoke.AndroidID != "fa88ca2833f243c5" || smoke.GUID != "123456789123456789123456789123456789" {
		t.Fatalf("device fields = %+v", smoke)
	}
	if smoke.Cmd != "wtlogin.login" || smoke.Seq != 10001 || smoke.SignUIN != "1911085102" {
		t.Fatalf("request fields = %+v", smoke)
	}
	if got := smoke.Buffer(); string(got) != "\x0a\x0b\x0c\x0d\x0e\x0f" {
		t.Fatalf("buffer = %x", got)
	}
}

func TestRuntimeControlsFromEnv(t *testing.T) {
	values := map[string]string{
		EnvVerbose:    "1",
		EnvEpoch:      " 1673390476 ",
		EnvRandomSeed: " seed-a ",
		EnvUID:        "10123",
	}
	controls := RuntimeControlsFromEnv(func(key string) string { return values[key] })
	if !controls.Verbose {
		t.Fatal("Verbose = false")
	}
	if controls.Epoch != 1673390476 {
		t.Fatalf("Epoch = %d", controls.Epoch)
	}
	if controls.RandomSeed != "seed-a" {
		t.Fatalf("RandomSeed = %q", controls.RandomSeed)
	}
	if controls.UID != 10123 {
		t.Fatalf("UID = %d", controls.UID)
	}

	controls = RuntimeControlsFromEnv(func(key string) string {
		if key == EnvEpoch {
			return "not-an-int"
		}
		return ""
	})
	if controls.Verbose || controls.Epoch != 0 || controls.RandomSeed != "" ||
		controls.UID != PackageUID || controls.PID != DefaultPID || controls.PPID != DefaultPPID {
		t.Fatalf("invalid/default controls = %+v", controls)
	}
}

func TestRuntimeUIDUsesFixedProfile(t *testing.T) {
	for _, epoch := range []int64{0, 1673390476, 1673390477, -1} {
		if got := RuntimeUID(epoch, 0); got != PackageUID {
			t.Fatalf("RuntimeUID(%d) = %d, want %d", epoch, got, PackageUID)
		}
	}
	if got := RuntimeUID(0, 10123); got != 10123 {
		t.Fatalf("RuntimeUID override = %d", got)
	}
	if got := RuntimeUID(0, -1); got != PackageUID {
		t.Fatalf("RuntimeUID invalid override = %d", got)
	}
}

func TestAndroidPaths(t *testing.T) {
	packageName := "com.tencent.tim"
	if ReportDevice() != "Redmi23013RK75C" {
		t.Fatalf("ReportDevice = %q", ReportDevice())
	}
	if got := APKPath(packageName); got != "/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/com.tencent.tim-xJKJPVp9lorkCgR_w5zhyA==/base.apk" {
		t.Fatalf("APKPath = %q", got)
	}
	if got := NativeLibraryDir(packageName); got != "/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/com.tencent.tim-xJKJPVp9lorkCgR_w5zhyA==/lib/arm64" {
		t.Fatalf("NativeLibraryDir = %q", got)
	}
	if got := FilesDir(packageName); got != "/data/user/0/com.tencent.tim/files" {
		t.Fatalf("FilesDir = %q", got)
	}
	if got := DtnFilesDir(packageName); got != "/data/user/0/com.tencent.tim/files/5463306EE50FE3AA" {
		t.Fatalf("DtnFilesDir = %q", got)
	}
	if got := ExternalFilesDir(); got != "/mnt/sdcard" {
		t.Fatalf("ExternalFilesDir = %q", got)
	}
	if !FileReadBlocked(packageName, "/data/data/com.tencent.tim/..") {
		t.Fatal("expected parent data path to be blocked")
	}
	if !FileReadBlocked(packageName, "\\data\\data\\com.tencent.tim\\..") {
		t.Fatal("expected Windows-style parent data path to be blocked")
	}
	if FileReadBlocked(packageName, "/data/user/0/com.tencent.tim/files") {
		t.Fatal("expected files dir to be readable")
	}
	if RuntimeEmptyReadablePath(packageName, "/data/app/~~hash/com.tencent.tim-x/base.apk") {
		t.Fatal("expected unknown app path to stay unresolved")
	}
	if !RuntimeEmptyReadablePath(packageName, "/data/user/0/com.tencent.tim/files/5463306EE50FE3AA") {
		t.Fatal("expected files path helper match; runtime resolver still applies /data/user failure first")
	}
	if RuntimeEmptyReadablePath(packageName, "/data/user/0/com.tencent.mobileqq/files") {
		t.Fatal("expected other package files path to be unresolved")
	}
	for _, path := range []string{"stdin", "stdout", "stderr", "/dev/pmsg0"} {
		if !RuntimeNullFile(path) {
			t.Fatalf("RuntimeNullFile(%s) = false", path)
		}
	}
	if RuntimeNullFile("/dev/null") {
		t.Fatal("unexpected RuntimeNullFile(/dev/null)")
	}
}

func TestRuntimeDirEntries(t *testing.T) {
	packageName := "com.tencent.mobileqq"
	nativeLibs := RuntimeNativeLibraryEntries()
	cases := map[string][]string{
		"/dev/__properties__":             {"properties_serial"},
		"/system/lib":                     {"libhwui.so"},
		"/data/data/com.tencent.mobileqq": {"files", "shared_prefs", "cache", "code_cache"},
		"/sdcard/Android":                 {"data", "obb"},
		"/sdcard/Android/":                {"data", "obb"},
		"/proc":                           {"1234"},
		NativeLibraryDir(packageName):     entryNames(nativeLibs),
	}
	for path, wantNames := range cases {
		entries, ok := RuntimeDirEntries(packageName, 1234, path)
		if !ok {
			t.Fatalf("RuntimeDirEntries(%s) not found", path)
		}
		if len(entries) != len(wantNames) {
			t.Fatalf("RuntimeDirEntries(%s) len=%d want %d: %+v", path, len(entries), len(wantNames), entries)
		}
		for i, want := range wantNames {
			if entries[i].Name != want {
				t.Fatalf("RuntimeDirEntries(%s)[%d] = %q, want %q", path, i, entries[i].Name, want)
			}
		}
	}
	if entries, ok := RuntimeDirEntries(packageName, 1234, "/unknown"); ok || entries != nil {
		t.Fatalf("unknown dir entries = %+v ok=%v", entries, ok)
	}
}

func TestRuntimeDirEntryTypesMatchKotlinDirectoryFileIO(t *testing.T) {
	packageName := "com.tencent.mobileqq"
	cases := map[string]map[string]bool{
		"/dev/__properties__": {
			"properties_serial": false,
		},
		"/system/lib": {
			"libhwui.so": false,
		},
		"/data/data/" + packageName: {
			"files":        true,
			"shared_prefs": true,
			"cache":        true,
			"code_cache":   true,
		},
		"/sdcard/Android": {
			"data": true,
			"obb":  true,
		},
		"/proc": {
			"1234": true,
		},
	}
	for path, want := range cases {
		entries, ok := RuntimeDirEntries(packageName, 1234, path)
		if !ok {
			t.Fatalf("RuntimeDirEntries(%s) not found", path)
		}
		for _, entry := range entries {
			if entry.Dir != want[entry.Name] {
				t.Fatalf("RuntimeDirEntries(%s) entry %q Dir=%v want %v", path, entry.Name, entry.Dir, want[entry.Name])
			}
		}
	}
}

func TestRuntimeNativeLibraryEntriesMatchKotlinFixture(t *testing.T) {
	entries := RuntimeNativeLibraryEntries()
	if len(entries) != 173 {
		t.Fatalf("RuntimeNativeLibraryEntries len=%d want 173", len(entries))
	}
	checks := map[int]string{
		0:   "libAkAudioInput.so",
		1:   "liblog.so",
		49:  "libpow.so",
		148: "libfekit.so",
		149: "libwind.so",
		150: "libfg.so",
		151: "libwtecdh.so",
		172: "libkernel.so",
	}
	for index, want := range checks {
		if entries[index].Name != want {
			t.Fatalf("RuntimeNativeLibraryEntries[%d] = %q, want %q", index, entries[index].Name, want)
		}
	}
	for _, entry := range entries {
		if entry.Dir {
			t.Fatalf("native library entry %q is marked as directory", entry.Name)
		}
	}
}

func entryNames(entries []DirEntry) []string {
	names := make([]string, len(entries))
	for i, entry := range entries {
		names[i] = entry.Name
	}
	return names
}
