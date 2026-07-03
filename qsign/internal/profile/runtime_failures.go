package profile

import (
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"
)

func RuntimeFailureErrno(path string) (int, bool) {
	switch {
	case path == "/data/data":
		return ErrnoEACCES, true
	case path == "v":
		return ErrnoENOENT, true
	case path == "/dev/urandom":
		return ErrnoENOENT, true
	case path == "/data/data/com.tencent.tim/lib/libwtecdh.so",
		path == "/system/lib64/libhoudini.so",
		path == "/system/lib/libhoudini.so",
		path == "/data/local/su",
		path == "/data/local/bin/su",
		path == "/data/local/xbin/su",
		path == "/sbin/su",
		path == "/su/bin/su",
		path == "/system/bin/su",
		path == "/system/bin/.ext/su",
		path == "/system/bin/failsafe/su",
		path == "/system/sd/xbin/su",
		path == "/system/usr/we-need-root/su",
		path == "/system/xbin/su",
		path == "/cache/su",
		path == "/data/su",
		path == "/dev/su":
		return ErrnoENOENT, true
	case strings.Contains(path, "busybox") || strings.Contains(path, "magisk"):
		return ErrnoENOENT, true
	default:
		return 0, false
	}
}

func RuntimeDataUserErrno(path string) (int, bool) {
	if !strings.HasPrefix(path, "/data/user/") {
		return 0, false
	}
	switch path {
	case "/data/user/0", "/data/user/999":
		return ErrnoEACCES, true
	default:
		return ErrnoENOENT, true
	}
}

func RuntimeDataDataErrno(packageName string, path string) (int, bool) {
	switch path {
	case "/data/data/" + packageName + "/files/mmkv/shamrock_config":
		return ErrnoENOENT, true
	default:
		return 0, false
	}
}

func RuntimeDirEntries(packageName string, pid int, path string) ([]DirEntry, bool) {
	switch path {
	case "/dev/__properties__":
		return []DirEntry{{Name: "properties_serial"}}, true
	case "/system/lib":
		return []DirEntry{{Name: "libhwui.so"}}, true
	case "/data/data/" + packageName:
		return []DirEntry{
			{Name: "files", Dir: true},
			{Name: "shared_prefs", Dir: true},
			{Name: "cache", Dir: true},
			{Name: "code_cache", Dir: true},
		}, true
	case "/sdcard/Android", "/sdcard/Android/":
		return []DirEntry{{Name: "data", Dir: true}, {Name: "obb", Dir: true}}, true
	case "/proc":
		return []DirEntry{{Name: procPIDName(pid), Dir: true}}, true
	case "/sys/devices/system/cpu":
		return []DirEntry{
			{Name: "core_ctl_isolated"},
			{Name: "cpu0", Dir: true},
			{Name: "cpu1", Dir: true},
			{Name: "cpu2", Dir: true},
			{Name: "cpu3", Dir: true},
			{Name: "cpu4", Dir: true},
			{Name: "cpu5", Dir: true},
			{Name: "cpu6", Dir: true},
			{Name: "cpu7", Dir: true},
			{Name: "cpufreq", Dir: true},
			{Name: "cpuidle", Dir: true},
			{Name: "hotplug", Dir: true},
			{Name: "isolated"},
			{Name: "kernel_max"},
			{Name: "modalias"},
			{Name: "offline"},
			{Name: "online"},
			{Name: "possible"},
			{Name: "power", Dir: true},
			{Name: "present"},
			{Name: "uevent"},
			{Name: "vulnerabilities", Dir: true},
		}, true
	case "/sys/devices/system/cpu/cpufreq":
		return runtimeCPUFreqEntries(), true
	case NativeLibraryDir(packageName):
		return RuntimeNativeLibraryEntries(), true
	default:
		if runtimeCPUDir(path) {
			return []DirEntry{
				{Name: "cache", Dir: true},
				{Name: "core_ctl", Dir: true},
				{Name: "cpu_capacity"},
				{Name: "cpufreq", Dir: true},
				{Name: "cpuidle", Dir: true},
				{Name: "hotplug", Dir: true},
				{Name: "isolate"},
				{Name: "online"},
				{Name: "power", Dir: true},
				{Name: "regs", Dir: true},
				{Name: "rq-stats", Dir: true},
				{Name: "sched_load_boost"},
				{Name: "topology", Dir: true},
				{Name: "uevent"},
			}, true
		}
		if runtimeCPUFreqDir(path) {
			return runtimeCPUFreqEntries(), true
		}
		return nil, false
	}
}

func runtimeCPUFreqEntries() []DirEntry {
	return []DirEntry{
		{Name: "affected_cpus"},
		{Name: "cpuinfo_max_freq"},
		{Name: "cpuinfo_min_freq"},
		{Name: "related_cpus"},
		{Name: "scaling_cur_freq"},
		{Name: "scaling_governor"},
		{Name: "scaling_max_freq"},
		{Name: "scaling_min_freq"},
	}
}

func runtimeCPUDir(path string) bool {
	if !strings.HasPrefix(path, "/sys/devices/system/cpu/cpu") {
		return false
	}
	suffix := strings.TrimPrefix(path, "/sys/devices/system/cpu/cpu")
	if len(suffix) != 1 {
		return false
	}
	return suffix[0] >= '0' && suffix[0] <= '7'
}

func runtimeCPUFreqDir(path string) bool {
	if !strings.HasPrefix(path, "/sys/devices/system/cpu/cpu") || !strings.HasSuffix(path, "/cpufreq") {
		return false
	}
	suffix := strings.TrimSuffix(strings.TrimPrefix(path, "/sys/devices/system/cpu/cpu"), "/cpufreq")
	if len(suffix) != 1 {
		return false
	}
	return suffix[0] >= '0' && suffix[0] <= '7'
}

func procPIDName(pid int) string {
	if pid <= 0 {
		return "28859"
	}
	return strconv.Itoa(pid)
}

func RuntimeNativeLibraryEntries() []DirEntry {
	return []DirEntry{
		{Name: "libAkAudioInput.so"},
		{Name: "liblog.so"},
		{Name: "libAkCompressor.so"},
		{Name: "liblogcathook.so"},
		{Name: "libAkDelay.so"},
		{Name: "liblzmadecode.so"},
		{Name: "libAkExpander.so"},
		{Name: "libmagicfaceDec.so"},
		{Name: "libAkFlanger.so"},
		{Name: "libmarsxlog.so"},
		{Name: "libAkGain.so"},
		{Name: "libmatrix-hookcommon.so"},
		{Name: "libAkGuitarDistortion.so"},
		{Name: "libmatrix-memoryhook.so"},
		{Name: "libAkHarmonizer.so"},
		{Name: "libmatrix-pthreadhook.so"},
		{Name: "libAkMatrixReverb.so"},
		{Name: "libmatrix-traffic.so"},
		{Name: "libAkMotion.so"},
		{Name: "libmbedtlsall.so"},
		{Name: "libAkParametricEQ.so"},
		{Name: "libmmkv.so"},
		{Name: "libAkPeakLimiter.so"},
		{Name: "libmodule_service.so"},
		{Name: "libAkPitchShifter.so"},
		{Name: "libmsfbootV2.so"},
		{Name: "libAkRecorder.so"},
		{Name: "libmsgbackup.so"},
		{Name: "libAkReflect.so"},
		{Name: "libnative-codec-jni.so"},
		{Name: "libAkRoomVerb.so"},
		{Name: "libnative-memory-library-lib.so"},
		{Name: "libAkSilenceGenerator.so"},
		{Name: "libnative_audio_record_v7a.so"},
		{Name: "libAkSineTone.so"},
		{Name: "libnativebitmap.so"},
		{Name: "libAkSoundSeedAir.so"},
		{Name: "libnativefilescan.so"},
		{Name: "libAkSoundSeedImpact.so"},
		{Name: "libnetworkbase_v1.3.so"},
		{Name: "libAkStereoDelay.so"},
		{Name: "liboclInfo.so"},
		{Name: "libAkSynthOne.so"},
		{Name: "libpiccryptor.so"},
		{Name: "libAkTimeStretch.so"},
		{Name: "libpixelutils.so"},
		{Name: "libAkToneGen.so"},
		{Name: "libpng-arm64-v8a.so"},
		{Name: "libAkTremolo.so"},
		{Name: "libpow.so"},
		{Name: "libAuro.so"},
		{Name: "libqav_video_effect.so"},
		{Name: "libBeaconDT.so"},
		{Name: "libqimei.so"},
		{Name: "libBugly_Native.so"},
		{Name: "libqq_la.so"},
		{Name: "libDBEncryptV2.so"},
		{Name: "libqqdid.so"},
		{Name: "libDBFix.so"},
		{Name: "libqwssl_1.0.2.so"},
		{Name: "libDecodeSo.so"},
		{Name: "librelax.so"},
		{Name: "libFTSDatabaseV2.so"},
		{Name: "librenderscript-toolkit.so"},
		{Name: "libGIFEngine.so"},
		{Name: "librlottie-image-loader.so"},
		{Name: "libGVoice.so"},
		{Name: "librlottie.so"},
		{Name: "libKcsdk-2.0.9.so"},
		{Name: "librmonitor_base.so"},
		{Name: "libLightQuic.so"},
		{Name: "librmonitor_memory.so"},
		{Name: "libMMANDKSignature.so"},
		{Name: "librtc_node_report.so"},
		{Name: "libMSFKernel.so"},
		{Name: "libshadowhook.so"},
		{Name: "libMasteringSuite.so"},
		{Name: "libsmart-blur.so"},
		{Name: "libMcDSP.so"},
		{Name: "libsonic.so"},
		{Name: "libMiniAppCore.so"},
		{Name: "libsqlite_qq.so"},
		{Name: "libPlayerCore.so"},
		{Name: "libsquarepants.so"},
		{Name: "libQBarMod.so"},
		{Name: "libstartup.so"},
		{Name: "libQQAudio3A.so"},
		{Name: "libstlport_shared.so"},
		{Name: "libQQAudioInput.so"},
		{Name: "libtav-resample.so"},
		{Name: "libQQAudioReceive.so"},
		{Name: "libtav_ffmpeg_cmd.so"},
		{Name: "libQQAudioSend.so"},
		{Name: "libtencentloc.so"},
		{Name: "libQSec.so"},
		{Name: "libtgpalite.so"},
		{Name: "libTcVpxDec.so"},
		{Name: "libthreadsuspend.so"},
		{Name: "libTcVpxEnc.so"},
		{Name: "libtrim_process_pie.so"},
		{Name: "libUE4.so"},
		{Name: "libtriton.so"},
		{Name: "libUE4Bundle-Splittables.so"},
		{Name: "libtry-alloc-lib.so"},
		{Name: "libYTCommon.so"},
		{Name: "libturingmfa.so"},
		{Name: "libamrnb.so"},
		{Name: "libturingxq.so"},
		{Name: "libandroidndkgif.so"},
		{Name: "libtv8rt.so"},
		{Name: "libapng.so"},
		{Name: "libtvideodownloadproxy.so"},
		{Name: "libaudiohelper.so"},
		{Name: "libtvideodownloadproxy_uniform.so"},
		{Name: "libbasic_share.so"},
		{Name: "libtxmapengine.so"},
		{Name: "libblur.so"},
		{Name: "libtxmapvis.so"},
		{Name: "libbsdiff.so"},
		{Name: "libunitedconfig.so"},
		{Name: "libbspatch.so"},
		{Name: "libunusedcodecheck.so"},
		{Name: "libbspatch_utils.so"},
		{Name: "libuploadnetwork_v1.3.so"},
		{Name: "libbugly_dumper.so"},
		{Name: "libuv.so"},
		{Name: "libbuglybacktrace.so"},
		{Name: "libuvjni.so"},
		{Name: "libbypass.so"},
		{Name: "libv8jni.so"},
		{Name: "libc++_shared.so"},
		{Name: "libvoicemessagedenoise.so"},
		{Name: "libcftutils_v1.3.1.so"},
		{Name: "libwarbler.so"},
		{Name: "libckeygenerator.so"},
		{Name: "libwcdb.so"},
		{Name: "libcodecsilk.so"},
		{Name: "libwechatbacktrace.so"},
		{Name: "libcodecwrapperV2.so"},
		{Name: "libwechatcommon.so"},
		{Name: "libcpu_v1.1.so"},
		{Name: "libwechatcrash.so"},
		{Name: "libcuckoo.so"},
		{Name: "libwechatns.so"},
		{Name: "libdjinni_interface_core_public.so"},
		{Name: "libwechatxlog.so"},
		{Name: "libdjinni_support_lib.so"},
		{Name: "libweibosdkcore.so"},
		{Name: "libfekit.so"},
		{Name: "libwind.so"},
		{Name: "libfg.so"},
		{Name: "libwtecdh.so"},
		{Name: "libfreetypejni.so"},
		{Name: "libwx-asr-vad.so"},
		{Name: "libgcloud.so"},
		{Name: "libwxaopenruntimejni.so"},
		{Name: "libgcloudcore.so"},
		{Name: "libx5linker.so"},
		{Name: "libgiflibra.so"},
		{Name: "libxphttpclientex.so"},
		{Name: "libgpro.so"},
		{Name: "libxplatform.so"},
		{Name: "libhttpdns.so"},
		{Name: "libxweb_linker.so"},
		{Name: "libiZotope.so"},
		{Name: "libzhitugif.so"},
		{Name: "libimage_gif.so"},
		{Name: "libzplan-android.so"},
		{Name: "libjlottie.so"},
		{Name: "libzplan_interface_dynamic.so"},
		{Name: "libjlz4.so"},
		{Name: "libzplan_service.so"},
		{Name: "libkernel.so"},
	}
}

func RuntimeEmptyReadablePath(packageName string, path string) bool {
	return strings.HasPrefix(path, FilesDir(packageName))
}

func FileReadBlocked(packageName string, path string) bool {
	switch path {
	case "\\data\\data\\" + packageName + "\\..",
		"/data/data/" + packageName + "/..",
		"/data/data/",
		"/data/data":
		return true
	default:
		return false
	}
}

func DefaultDTCProfile() DTCProfile {
	return DTCProfile{
		AppVersionName: DefaultQSignVersion,
		AppVersionCode: "8032",
		AppInstallTime: "1673390476000",
		Density:        "1.3125",
		FontDPI:        "1.3125",
		ScreenSize:     "[800,1217]",
		Storage:        "137438953471",
		IME:            "com.netease.nemu_vinput.nemu/com.android.inputmethodcommon.SoftKeyboard",
		UID:            strconv.Itoa(int(PackageUID)),
		BatteryCap:     "",
		PluginInfo:     "adb|1|[com.android.settings:无障碍功能菜单]|[]|0|-1",
	}
}

func DTCAppInstallTime(epochMS int64) string {
	if epochMS <= 0 {
		return DefaultDTCProfile().AppInstallTime
	}
	return strconv.FormatInt(epochMS-10000, 10)
}

func QSecEstValue(p QSecEstProfile, id int32) (string, bool) {
	if p.PackageName == "" {
		p.PackageName = DefaultPackageName
	}
	if p.Version == "" {
		p.Version = DefaultQSignVersion
	}
	if p.Code == "" {
		p.Code = DefaultDTCProfile().AppVersionCode
	}
	switch id {
	case 0:
		return "26", true
	case 1:
		return "k1", true
	case 23:
		return "8", true
	case 25:
		return "0.0.12", true
	case 26:
		return QSecSignatureMD5, true
	case 27, 31, 46, 47, 48, 49, 68, 78, 83, 87, 88:
		return "0", true
	case 28, 43:
		return p.PackageName, true
	case 41:
		return "", true
	case 42:
		return "WiFi", true
	case 44:
		return "1919810", true
	case 45:
		return "114514", true
	case 50:
		return "1145141919", true
	case 51:
		return p.Version, true
	case 52:
		return p.Code, true
	case 70:
		return "java.agent", true
	case 71, 80:
		return "Asia/Shanghai", true
	case 72:
		return "800,1217", true
	case 73:
		return "8.0", true
	case 74:
		return "200", true
	case 75:
		if p.RandomSeed != "" {
			return strconv.Itoa(deterministicRange("QSecEst:75:"+p.RandomSeed, 0, 500000)), true
		}
		return "114514", true
	case 76:
		return "1,20,50", true
	case 77:
		return "34359738368", true
	case 79:
		return "1.1.2", true
	case 81:
		return "zh", true
	case 82:
		return "90721E0B3AAA7F77503B6ABEDD960C2E", true
	case 86:
		if p.RandomSeed != "" {
			return deterministicAlphaNum("QSecEst:86:"+p.RandomSeed, 32), true
		}
		return "abcdefghijklmnopqrstuvwxyzABCDEF", true
	case 89:
		if p.EpochMS > 0 {
			return strconv.FormatInt(p.EpochMS, 10), true
		}
		return "1673390476000", true
	}
	if id >= 90 && id <= 105 {
		return "0", true
	}
	return "", false
}

func deterministicRange(seed string, min int, max int) int {
	if max < min {
		return min
	}
	sum := sha256.Sum256([]byte(seed))
	span := max - min + 1
	value := int(sum[0])<<24 | int(sum[1])<<16 | int(sum[2])<<8 | int(sum[3])
	if value < 0 {
		value = -value
	}
	return min + value%span
}

func deterministicAlphaNum(seed string, length int) string {
	if length <= 0 {
		return ""
	}
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	var b strings.Builder
	counter := 0
	for b.Len() < length {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", seed, counter)))
		for _, value := range sum {
			if b.Len() >= length {
				break
			}
			b.WriteByte(alphabet[int(value)%len(alphabet)])
		}
		counter++
	}
	return b.String()
}

func DeterministicUUID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	b := append([]byte(nil), sum[:16]...)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4],
		b[4:6],
		b[6:8],
		b[8:10],
		b[10:16],
	)
}

func SecProtocolAppCode(version string) (int32, bool) {
	switch version {
	case "3.5.1":
		return 345546704, true
	case "3.5.2":
		return 345971138, true
	default:
		return 0, false
	}
}
