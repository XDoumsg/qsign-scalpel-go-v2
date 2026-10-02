package profile

import (
	"strings"
	"testing"
)

func TestRuntimeVFSDefaults(t *testing.T) {
	if BuildSDKInt != 26 {
		t.Fatalf("BuildSDKInt = %d", BuildSDKInt)
	}
	props := AndroidProperties()
	if props["ro.build.version.release"] != ReportAndroidOS {
		t.Fatalf("Android version properties = %#v", props)
	}
	if _, ok := props["ro.build.version.sdk"]; ok {
		t.Fatalf("ro.build.version.sdk must stay unpublished: %#v", props)
	}
	if props["ro.product.brand"] != ReportBrand || props["ro.product.model"] != ReportModel {
		t.Fatalf("Android identity properties = %#v", props)
	}
	if props["ro.build.display.id"] != "TKQ1.220905.001 release-keys" || props["ro.build.tags"] != "release-keys" {
		t.Fatalf("Android build tags = %#v", props)
	}
	if props["ro.build.version.security_patch"] != "" {
		t.Fatalf("unknown security patch should remain empty: %q", props["ro.build.version.security_patch"])
	}
	if ApplicationTargetSDKVersion != 29 {
		t.Fatalf("ApplicationTargetSDKVersion = %d", ApplicationTargetSDKVersion)
	}
	if RandomReadSize != 8192 {
		t.Fatalf("RandomReadSize = %d", RandomReadSize)
	}
	if DefaultRandomSeed == "" {
		t.Fatal("DefaultRandomSeed should not be empty")
	}
	if got := string(RuntimeCPUInfo()); !strings.Contains(got, "processor\t: 7") || !strings.Contains(got, "CPU part\t: 0xd48") {
		t.Fatalf("RuntimeCPUInfo = %q", got)
	}
	if got := string(RuntimeMemInfo()); !strings.Contains(got, "MemTotal:       11444400 kB") || !strings.Contains(got, "CmaFree:               0 kB") {
		t.Fatalf("RuntimeMemInfo = %q", got)
	}
	if got := string(RuntimeProcStatus(1234)); !strings.Contains(got, "Pid:\t1234") ||
		!strings.Contains(got, "Uid:\t10272\t10272\t10272\t10272") ||
		!strings.Contains(got, "RssAnon:\t  481564 kB") ||
		!strings.Contains(got, "Seccomp_filters:\t1") ||
		!strings.Contains(got, "voluntary_ctxt_switches:\t819637") {
		t.Fatalf("RuntimeProcStatus = %q", got)
	}
	if got := string(RuntimeProcStat()); !strings.Contains(got, "cpu7 9951587") ||
		!strings.Contains(got, "intr 6499860109") ||
		!strings.Contains(got, "btime 1686854207") {
		t.Fatalf("RuntimeProcStat = %q", got)
	}
	if got := string(RuntimeProcMounts()); !strings.Contains(got, "/apex/com.android.tzdata") ||
		!strings.Contains(got, "/storage/emulated/0/Android/data") ||
		!strings.Contains(got, "/data/user/0 f2fs") {
		t.Fatalf("RuntimeProcMounts = %q", got)
	}
	if got := string(RuntimeSOCSerialNumber()); got != "0x0000043be8571339" {
		t.Fatalf("RuntimeSOCSerialNumber = %q", got)
	}
	if got := string(RuntimeBootID("")); got != DefaultBootID {
		t.Fatalf("RuntimeBootID default = %q", got)
	}
	if got := string(RuntimeBootID("boot-a")); got != "boot-a" {
		t.Fatalf("RuntimeBootID override = %q", got)
	}
	if got := string(RuntimeSELinuxPreviousContext()); got != "u:r:untrusted_app_30:s0:c15,c257,c512,c768" {
		t.Fatalf("RuntimeSELinuxPreviousContext = %q", got)
	}
	if got := string(RuntimeCmdline("com.tencent.mobileqq")); got != "com.tencent.mobileqq:MSF" {
		t.Fatalf("RuntimeCmdline mobileqq = %q", got)
	}
	if got := string(RuntimeCmdline("com.tencent.tim")); got != "com.tencent.tim" {
		t.Fatalf("RuntimeCmdline tim = %q", got)
	}
	if got := string(RuntimeStarESTXML()); !strings.Contains(got, "NS23gm77vjYiyYK554L4aY0SYG5Xgjje") {
		t.Fatalf("RuntimeStarESTXML = %q", got)
	}
	if got := RuntimeQSecDataFile(); len(got) != 65 || got[0] != 0x61 || got[len(got)-1] != 0xaa {
		t.Fatalf("RuntimeQSecDataFile = %x", got)
	}
	if got := RuntimeELFStub(); len(got) != 8 || string(got[:4]) != "\x7fELF" {
		t.Fatalf("RuntimeELFStub = %x", got)
	}
	if got, ok := RuntimeCPUFreq("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq"); !ok || string(got) != "1785600\n" {
		t.Fatalf("RuntimeCPUFreq max = %q ok=%v", got, ok)
	}
	if got, ok := RuntimeCPUFreq("/sys/devices/system/cpu/cpu7/cpufreq/scaling_governor"); !ok || string(got) != "schedutil\n" {
		t.Fatalf("RuntimeCPUFreq governor = %q ok=%v", got, ok)
	}
	if got, ok := RuntimeCPUFreq("/sys/devices/system/cpu/online"); !ok || string(got) != "0-7\n" {
		t.Fatalf("RuntimeCPUFreq online = %q ok=%v", got, ok)
	}
	if got, ok := RuntimeCPUFreq("/sys/devices/system/cpu/cpu0/cpufreq/unknown"); ok || got != nil {
		t.Fatalf("RuntimeCPUFreq unknown = %q ok=%v", got, ok)
	}
	failureCases := map[string]int{
		"/data/data":                ErrnoEACCES,
		"v":                         ErrnoENOENT,
		"/system/bin/su":            ErrnoENOENT,
		"/system/xbin/busybox":      ErrnoENOENT,
		"/sbin/.magisk/mirror/su":   ErrnoENOENT,
		"/system/lib/libhoudini.so": ErrnoENOENT,
	}
	for path, want := range failureCases {
		got, ok := RuntimeFailureErrno(path)
		if !ok || got != want {
			t.Fatalf("RuntimeFailureErrno(%s) = %d ok=%v, want %d", path, got, ok, want)
		}
	}
	if got, ok := RuntimeFailureErrno("/system/bin/sh"); ok || got != 0 {
		t.Fatalf("RuntimeFailureErrno(/system/bin/sh) = %d ok=%v", got, ok)
	}
	dataUserCases := map[string]int{
		"/data/user/0":                      ErrnoEACCES,
		"/data/user/999":                    ErrnoEACCES,
		"/data/user/10":                     ErrnoENOENT,
		"/data/user/0/com.tencent.mobileqq": ErrnoENOENT,
	}
	for path, want := range dataUserCases {
		got, ok := RuntimeDataUserErrno(path)
		if !ok || got != want {
			t.Fatalf("RuntimeDataUserErrno(%s) = %d ok=%v, want %d", path, got, ok, want)
		}
	}
	if got, ok := RuntimeDataUserErrno("/data/data"); ok || got != 0 {
		t.Fatalf("RuntimeDataUserErrno(/data/data) = %d ok=%v", got, ok)
	}
}

func TestMMKVAndSystemValues(t *testing.T) {
	mmkvCases := map[string]string{
		"o3_switch_Xwid":                                   "1",
		"DeviceToken-APN-V001":                             "-1",
		"USB-ST-20231221":                                  "mtp,adb",
		"SIM-ST-20231221":                                  "0",
		"SensorList-20231221":                              DefaultTimeMD5Hex,
		"FONT-LIST-20231221":                               DefaultTimeMD5Hex,
		"ASSIST-LIST-20231221":                             "[]",
		"SYSTEM_STARTTIME-20240104":                        "1673390376000",
		"o3_sign_duration_20251016":                        "100",
		"o3_sign_enable_20251016":                          "1",
		"o3_sign_sample_20251016":                          "9000",
		"v_c_d_t_t_202521291719":                           "3",
		"MQQ_SP_DEVICETOKEN_DID_DEVICEIDUUID_202207072241": DefaultDeviceUUID,
		"write1-wvuuid-V001":                               DefaultWVUUID,
	}
	for key, want := range mmkvCases {
		if got := MMKVValue(key); got != want {
			t.Fatalf("MMKVValue(%s) = %q, want %q", key, got, want)
		}
		if got, ok := LookupMMKVValue(key); !ok || got != want {
			t.Fatalf("LookupMMKVValue(%s) = %q ok=%v, want %q", key, got, ok, want)
		}
	}
	if got, ok := LookupMMKVValue("unexpected"); ok || got != "" {
		t.Fatalf("LookupMMKVValue(unexpected) = %q ok=%v", got, ok)
	}
	qsecMMKVCases := map[string]string{
		"o3_switch_XXSignPerfTest":      "",
		"o3_switch_31":                  "",
		"SensorList-20231221":           DefaultTimeMD5Hex,
		"USB-ST-20231221":               "mtp,adb",
		"SIM-ST-20231221":               "0",
		"FONT-LIST-20231221":            DefaultTimeMD5Hex,
		"ASSIST-LIST-20231221":          "[]",
		"ASSIST-LIST-20241209":          "[]",
		"SYSTEM_STARTTIME-20240104":     "1673379024581",
		"bootrecord@202407251547":       "",
		"HighReliabilityReporterCache":  "",
		"QSEC.P.CONFIG.module.20240618": "0",
		"yyb_token_202507301625_1":      "",
	}
	for key, want := range qsecMMKVCases {
		if got := QSecMMKVValue(key); got != want {
			t.Fatalf("QSecMMKVValue(%s) = %q, want %q", key, got, want)
		}
		if got, ok := LookupQSecMMKVValue(key); !ok || got != want {
			t.Fatalf("LookupQSecMMKVValue(%s) = %q ok=%v, want %q", key, got, ok, want)
		}
	}
	if got, ok := LookupQSecMMKVValue("DeviceToken-APN-V001"); ok || got != "" {
		t.Fatalf("LookupQSecMMKVValue(DeviceToken-APN-V001) = %q ok=%v", got, ok)
	}

	systemCases := map[string]string{
		"user.locale":          "zh-CN",
		"http.agent":           "Dalvik/2.1.0 (Linux; U; Android 8.0; 23013RK75C Build/TKQ1.220905.001)",
		"persist.sys.timezone": "-1",
		"java.boot.class.path": "/system/framework/core-oj.jar:/system/framework/core-libart.jar:/system/framework/conscrypt.jar:/system/frameworkhttp.jar:/system/framework/bouncycastle.jar:/system/framework/apache-xml.jar:/system/framework/legacy-test.jar:/system/framework/ext.jar:/system/framework/framework.jar:/system/framework/telephony-common.jar:/system/frameworkoip-common.jar:/system/framework/ims-common.jar:/system/framework/org.apache.http.legacy.boot.jar:/system/framework/android.hidl.base-V1.0-java.jar:/system/framework/android.hidl.manager-V1.0-java.jar:/system/framework/mediatek-common.jar:/system/framework/mediatek-framework.jar:/system/framework/mediatek-telephony-common.jar:/system/framework/mediatek-telephony-base.jar:/system/framework/mediatek-ims-common.jar:/system/framework/mediatek-telecom-common.jar:/system/framework/mediatek-cta.jar",
	}
	for key, want := range systemCases {
		if got := SystemValue(key); got != want {
			t.Fatalf("SystemValue(%s) = %q, want %q", key, got, want)
		}
		if got, ok := LookupSystemValue(key); !ok || got != want {
			t.Fatalf("LookupSystemValue(%s) = %q ok=%v, want %q", key, got, ok, want)
		}
	}
	if got, ok := LookupSystemValue("unexpected"); ok || got != "" {
		t.Fatalf("LookupSystemValue(unexpected) = %q ok=%v", got, ok)
	}
}

func TestTimeDerivedMMKVValues(t *testing.T) {
	const epochMS = int64(1673390476000)
	if got := TimeMD5Hex(epochMS); got != "bbf3f15dfbffedcac3030fbd619f64e5" {
		t.Fatalf("TimeMD5Hex = %q", got)
	}
	if got := MMKVSystemStartTime(epochMS); got != "1673390326000" {
		t.Fatalf("MMKVSystemStartTime = %q", got)
	}
	if got := QSecSystemStartTime(epochMS); got != "1673379024581" {
		t.Fatalf("QSecSystemStartTime = %q", got)
	}
	if TimeMD5Hex(0) != "" || MMKVSystemStartTime(0) != "" || QSecSystemStartTime(0) != "" {
		t.Fatal("zero epoch should keep time-derived values unresolved")
	}
}

func TestDeepSleepCheckResult(t *testing.T) {
	if got := DeepSleepCheckResult(""); got != "0.05" {
		t.Fatalf("default deep sleep = %q", got)
	}
	if got := DeepSleepCheckResult("seed-a"); got != "0.031" {
		t.Fatalf("seed-a deep sleep = %q", got)
	}
	if got := DeepSleepCheckResult("seed-b"); got != "0.078" {
		t.Fatalf("seed-b deep sleep = %q", got)
	}
}
