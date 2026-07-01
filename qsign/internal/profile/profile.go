package profile

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultPackageName          = "com.tencent.mobileqq"
	PackageUID                  = int32(10272)
	DefaultPID                  = 20019
	DefaultPPID                 = 2032
	ErrnoENOENT                 = 2
	ErrnoEACCES                 = 13
	DefaultQSignVersion         = "9.1.55"
	ReportVersion               = "6.100.248"
	ReportAndroidOS             = "12"
	ReportBrand                 = "Redmi"
	ReportModel                 = "23013RK75C"
	RandomReadSize              = 8192
	BuildSDKInt                 = int32(26)
	ApplicationTargetSDKVersion = int32(29)
	DefaultRandomSeed           = "qsign-go-deterministic-urandom-seed-0123456789"
	DefaultBootID               = "64c3a6bf-137c-4736-aaf0-c9686ab91c3f"
	QSecSignatureMD5            = "90721E0B3A587F77503B6ABEDD960C2E"
	DefaultDeviceUUID           = "00000000-0000-4000-8000-000000000001"
	DefaultWVUUID               = "00000000-0000-4000-8000-000000000002"
	MMKVStartOffsetMS           = int64(150000)
	QSecStartOffsetMS           = int64(11451419)
	DefaultTimeMD5Hex           = "bbf3f15dfbffedcac3030fbd619f64e5"
	EnvVerbose                  = "QSIGN_VERBOSE"
	EnvEpoch                    = "QSIGN_EPOCH"
	EnvRandomSeed               = "QSIGN_RANDOM_SEED"
	EnvUID                      = "QSIGN_UID"
	EnvPID                      = "QSIGN_PID"
	EnvPPID                     = "QSIGN_PPID"
)

type RuntimeControls struct {
	Verbose    bool
	Epoch      int64
	RandomSeed string
	UID        int32
	PID        int
	PPID       int
}

func DefaultRuntimeControls() RuntimeControls {
	return RuntimeControls{
		UID:  PackageUID,
		PID:  DefaultPID,
		PPID: DefaultPPID,
	}
}

func RuntimeControlsFromEnv(lookup func(string) string) RuntimeControls {
	if lookup == nil {
		lookup = func(string) string { return "" }
	}
	controls := DefaultRuntimeControls()
	controls.Verbose = strings.TrimSpace(lookup(EnvVerbose)) == "1"
	controls.Epoch = int64Control(lookup(EnvEpoch))
	controls.RandomSeed = strings.TrimSpace(lookup(EnvRandomSeed))
	if uid := int32Control(lookup(EnvUID)); uid > 0 {
		controls.UID = uid
	}
	if pid := int(int32Control(lookup(EnvPID))); pid > 0 {
		controls.PID = pid
	}
	if ppid := int(int32Control(lookup(EnvPPID))); ppid > 0 {
		controls.PPID = ppid
	}
	return controls
}

func RuntimeUID(epochSeconds int64, override int32) int32 {
	if override > 0 {
		return override
	}
	var millis int64
	if epochSeconds > 0 {
		millis = epochSeconds * 1000
	} else {
		millis = time.Now().UnixMilli()
	}
	return int32(millis%200 + 10106)
}

type SmokeInputProfile struct {
	UIN       int64
	AndroidID string
	GUID      string
	Qimei36   string
	Cmd       string
	BufferHex string
	Seq       int32
	SignUIN   string
}

func DefaultSmokeInputProfile() SmokeInputProfile {
	return SmokeInputProfile{
		UIN:       10086,
		AndroidID: "fa88ca2833f243c5",
		GUID:      "123456789123456789123456789123456789",
		Qimei36:   "",
		Cmd:       "wtlogin.login",
		BufferHex: "0A0B0C0D0E0F",
		Seq:       10001,
		SignUIN:   "1911085102",
	}
}

func (p SmokeInputProfile) Buffer() []byte {
	data, err := hex.DecodeString(p.BufferHex)
	if err != nil {
		return nil
	}
	return data
}

func int64Control(raw string) int64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0
	}
	return value
}

func int32Control(raw string) int32 {
	value := int64Control(raw)
	if value <= 0 {
		return 0
	}
	return int32(value)
}

func AndroidProperties() map[string]string {
	return map[string]string{
		"ro.build.id":                     "TKQ1.220905.001",
		"ro.build.display.id":             "TKQ1.220905.001 test-keys",
		"ro.product.device":               "mondrian",
		"ro.product.name":                 "mondrian",
		"ro.product.board":                "taro",
		"ro.product.manufacturer":         "Xiaomi",
		"ro.product.brand":                "Redmi",
		"ro.bootloader":                   "unknown",
		"persist.sys.timezone":            "Asia/Shanghai",
		"ro.hardware":                     "qcom",
		"ro.product.cpu.abilist":          "arm64-v8a, armeabi-v7a, armeabi",
		"ro.build.version.incremental":    "V14.0.18.0.CNMLGB",
		"ro.build.version.release":        "8.0",
		"ro.build.version.base_os":        "",
		"ro.boot.container":               "",
		"ro.vendor.build.fingerprint":     "",
		"ro.build.expect.bootloader":      "",
		"ro.build.expect.baseband":        "",
		"ro.build.version.security_patch": "2077-2-29",
		"ro.build.version.preview_sdk":    "0",
		"ro.build.version.codename":       "REL",
		"ro.build.version.all_codenames":  "REL",
		"ro.build.type":                   "user",
		"ro.build.tags":                   "release-keys",
		"ro.treble.enabled":               "true",
		"ro.build.date.utc":               "1673390476",
		"ro.build.user":                   "",
		"ro.build.host":                   "build",
		"net.bt.name":                     "Android",
		"ro.build.characteristics":        "default",
		"ro.build.description":            "mondrian-user 12 TKQ1.220905.001 release-keys",
		"ro.product.locale":               "zh-CN",
		"ro.build.flavor":                 "full_miui_64-user",
		"ro.config.ringtone":              "Ring_Synth_04.ogg",
		"ro.recovery_id":                  "0x11451419",
		"gsm.version.baseband":            "MOLY.LR12A.R3.MP.V79.P10",
	}
}

func AndroidProperty(key string) string {
	value, _ := LookupAndroidProperty(key)
	return value
}

func LookupAndroidProperty(key string) (string, bool) {
	value, ok := AndroidProperties()[key]
	return value, ok
}

func ReportDevice() string {
	return ReportBrand + ReportModel
}

func APKPath(packageName string) string {
	return "/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/" + packageName + "-xJKJPVp9lorkCgR_w5zhyA==/base.apk"
}

func NativeLibraryDir(packageName string) string {
	return "/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/" + packageName + "-xJKJPVp9lorkCgR_w5zhyA==/lib/arm64"
}

func FilesDir(packageName string) string {
	return "/data/user/0/" + packageName + "/files"
}

func DtnFilesDir(packageName string) string {
	return FilesDir(packageName) + "/5463306EE50FE3AA"
}

func ExternalFilesDir() string {
	return "/mnt/sdcard"
}

func RuntimeCPUInfo() []byte {
	block := strings.TrimSpace(`
processor	: 0
BogoMIPS	: 38.40
Features	: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bti
CPU implementer	: 0x41
CPU architecture: 8
CPU variant	: 0x0
CPU part	: 0xd46
CPU revision	: 3

processor	: 1
BogoMIPS	: 38.40
Features	: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bti
CPU implementer	: 0x41
CPU architecture: 8
CPU variant	: 0x0
CPU part	: 0xd46
CPU revision	: 3

processor	: 2
BogoMIPS	: 38.40
Features	: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bti
CPU implementer	: 0x41
CPU architecture: 8
CPU variant	: 0x0
CPU part	: 0xd46
CPU revision	: 3

processor	: 3
BogoMIPS	: 38.40
Features	: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bti
CPU implementer	: 0x41
CPU architecture: 8
CPU variant	: 0x0
CPU part	: 0xd46
CPU revision	: 3

processor	: 4
BogoMIPS	: 38.40
Features	: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bti
CPU implementer	: 0x41
CPU architecture: 8
CPU variant	: 0x2
CPU part	: 0xd47
CPU revision	: 0

processor	: 5
BogoMIPS	: 38.40
Features	: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bti
CPU implementer	: 0x41
CPU architecture: 8
CPU variant	: 0x2
CPU part	: 0xd47
CPU revision	: 0

processor	: 6
BogoMIPS	: 38.40
Features	: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bti
CPU implementer	: 0x41
CPU architecture: 8
CPU variant	: 0x2
CPU part	: 0xd47
CPU revision	: 0

processor	: 7
BogoMIPS	: 38.40
Features	: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bti
CPU implementer	: 0x41
CPU architecture: 8
CPU variant	: 0x2
CPU part	: 0xd48
CPU revision	: 0
`)
	return []byte(block + "\n")
}

func RuntimeMemInfo() []byte {
	block := strings.TrimSpace(`
MemTotal:       11444400 kB
MemFree:          444328 kB
MemAvailable:    3060808 kB
Buffers:            2292 kB
Cached:          2735080 kB
SwapCached:            0 kB
Active:          1430388 kB
Inactive:        6251000 kB
Active(anon):      28972 kB
Inactive(anon):  5323536 kB
Active(file):    1401416 kB
Inactive(file):   927464 kB
Unevictable:      192884 kB
Mlocked:          191652 kB
SwapTotal:             0 kB
SwapFree:              0 kB
Dirty:              2540 kB
Writeback:             0 kB
AnonPages:       5136980 kB
Mapped:          1164384 kB
Shmem:            221712 kB
KReclaimable:     871112 kB
Slab:             673940 kB
SReclaimable:     180828 kB
SUnreclaim:       493112 kB
KernelStack:      108816 kB
ShadowCallStack:   27232 kB
PageTables:       186052 kB
NFS_Unstable:          0 kB
Bounce:                0 kB
WritebackTmp:          0 kB
CommitLimit:     5722200 kB
Committed_AS:   192359556 kB
VmallocTotal:   262930368 kB
VmallocUsed:      303412 kB
VmallocChunk:          0 kB
Percpu:            13888 kB
AnonHugePages:         0 kB
ShmemHugePages:        0 kB
ShmemPmdMapped:        0 kB
FileHugePages:      4096 kB
FilePmdMapped:      4096 kB
CmaTotal:         499712 kB
CmaFree:               0 kB
`)
	return []byte(block)
}

func RuntimeProcStatus(pid int) []byte {
	pidText := procPIDName(pid)
	block := strings.Join([]string{
		"Name:\tencent.mobileqq",
		"Umask:\t0077",
		"State:\tS (sleeping)",
		"Tgid:\t" + pidText,
		"Ngid:\t0",
		"Pid:\t" + pidText,
		"PPid:\t1180",
		"TracerPid:\t0",
		"Uid:\t10281\t10281\t10281\t10281",
		"Gid:\t10281\t10281\t10281\t10281",
		"FDSize:\t1024",
		"Groups:\t1079 3001 3002 3003 9997 20281 50281 99909997 ",
		"VmPeak:\t76966256 kB",
		"VmSize:\t74489196 kB",
		"VmLck:\t       0 kB",
		"VmPin:\t       0 kB",
		"VmHWM:\t 1332896 kB",
		"VmRSS:\t  653604 kB",
		"RssAnon:\t  481564 kB",
		"RssFile:\t  156120 kB",
		"RssShmem:\t   15920 kB",
		"VmData:\t 7587328 kB",
		"VmStk:\t    8192 kB",
		"VmExe:\t       8 kB",
		"VmLib:\t  432720 kB",
		"VmPTE:\t    7252 kB",
		"VmSwap:\t       0 kB",
		"CoreDumping:\t0",
		"THP_enabled:\t1",
		"Threads:\t373",
		"SigQ:\t0/42559",
		"SigPnd:\t0000000000000000",
		"ShdPnd:\t0000000000000000",
		"SigBlk:\t0000000080001200",
		"SigIgn:\t0000000000001001",
		"SigCgt:\t0000006e400086fc",
		"CapInh:\t0000000000000000",
		"CapPrm:\t0000000000000000",
		"CapEff:\t0000000000000000",
		"CapBnd:\t0000000000000000",
		"CapAmb:\t0000000000000000",
		"NoNewPrivs:\t0",
		"Seccomp:\t2",
		"Seccomp_filters:\t1",
		"Speculation_Store_Bypass:\tthread vulnerable",
		"Cpus_allowed:\t07",
		"Cpus_allowed_list:\t0-2",
		"Mems_allowed:\t1",
		"Mems_allowed_list:\t0",
		"voluntary_ctxt_switches:\t819637",
		"nonvoluntary_ctxt_switches:\t82707",
	}, "\n")
	return []byte(block + "\n")
}

func RuntimeProcStat() []byte {
	block := strings.Join([]string{
		"cpu  70908543 2318391 57682285 205626547 265784 11502233 1505790 0 0 0",
		"cpu0 7302248 343336 11528431 26247442 27384 2556821 401344 0 0 0",
		"cpu1 9124285 580758 11024217 24904821 29376 2635234 311959 0 0 0",
		"cpu2 8461182 354844 10910391 3640938 4786 2546246 249470 0 0 0",
		"cpu3 7376835 227391 10245171 4156813 4695 2394473 281332 0 0 0",
		"cpu4 10388918 244107 4595589 34689258 56474 439396 62430 0 0 0",
		"cpu5 9161975 185637 3753596 36858345 42296 357412 122333 0 0 0",
		"cpu6 9141509 191244 3678030 37028283 42926 347915 55033 0 0 0",
		"cpu7 9951587 191070 1946857 38100643 57843 224732 21887 0 0 0",
		"intr 6499860109 0 3774845260 213595275 0 0 0 439330144 0 0 0 0 1432590806 0 0 0 0 0 0 8 7784 4505 0 0 0 43914228 87884 6656429 6883140 0 13 115199397 0 0 0 2 36941907 0 79802 19529541 0 50496389 0 0 0 0 0 0 0 0 0 0 0 0 0 99467 0 0 0 0 0 0 0 0 0 0 0 0 215 0 0 0 0 0 0 0 0 0 0 0 0 0 868825 523151 0 0 0 2 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 63205753 0 0 0 0 0 0 76117 0 0 0 0 30879 95857882 0 0 212 0 1276 0 24696 45 0 0 0 0 25295 0 0 0 0 0 0 171894 0 0 0 0 0 0 0 0 110527 0 0 6774417 0 0 1 0 5053790 0 3597 0 0 0 0 0 0 0 13 0 0 0 0 27028 0 0 0 0 0 0 0 8024 94 9 4138 1 17 3 47020 0 22 4 3 0 18361 50 2354 4143 0 0 0 0 0 0 1 1 0 0 1 1 0 0 1 1 0 0 0 0 1 1 0 48909549 37401 0 0 0 64 139379 55198 30 501 5983325 470270 831 0 0 0 0 0 9570 3840590 1661765 1367111 2518122 1384219 0 733594 0 0 0 0 0 0 0 0 0 0 0 14 0 0 0 101135 0 238315 972017 20683186 96649293 6 1420 0 0 0 0 0 0 0 0 0 0 0 0 1001357",
		"ctxt 9964111933",
		"btime 1686854207",
		"processes 27829795",
		"procs_running 3",
		"procs_blocked 0",
		"softirq 646165898 227595 128247124 464901 50364798 35293690 0 9753380 65978203 58578 355777629",
	}, "\n")
	return []byte(block + "\n")
}

func RuntimeSOCSerialNumber() []byte {
	return []byte("0x0000043be8571339")
}

func RuntimeBootID(bootID string) []byte {
	if bootID == "" {
		bootID = DefaultBootID
	}
	return []byte(bootID)
}

func RuntimeSELinuxPreviousContext() []byte {
	return []byte("u:r:untrusted_app_30:s0:c15,c257,c512,c768")
}

func RuntimeCmdline(packageName string) []byte {
	if packageName == "com.tencent.tim" {
		return []byte(packageName)
	}
	return []byte(packageName + ":MSF")
}

func RuntimeNullFile(path string) bool {
	switch path {
	case "stdin", "stdout", "stderr", "/dev/pmsg0":
		return true
	default:
		return false
	}
}

func RuntimeStarESTXML() []byte {
	return []byte("<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n    <string name=\"id\">NS23gm77vjYiyYK554L4aY0SYG5Xgjje</string>\n</map>")
}

func RuntimeQSecDataFile() []byte {
	data, err := hex.DecodeString("619F9042CA821CF91DFAF172D464FFC7A6CB8E024CC053F7438429FA38E86854471D6B0A9DE4C39BF02DC18C0CC54A715C9210E8A32B284366849CBB7F88C634AA")
	if err != nil {
		return nil
	}
	return data
}

func RuntimeELFStub() []byte {
	return []byte{0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00}
}

func RuntimeCPUFreq(path string) ([]byte, bool) {
	switch path {
	case "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq":
		return []byte("1804800"), true
	case "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_min_freq":
		return []byte("300000"), true
	case "/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq":
		return []byte("1670400"), true
	default:
		return nil, false
	}
}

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

type DirEntry struct {
	Name string
	Dir  bool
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
	case NativeLibraryDir(packageName):
		return RuntimeNativeLibraryEntries(), true
	default:
		return nil, false
	}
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

type DTCProfile struct {
	AppVersionName string
	AppVersionCode string
	AppInstallTime string
	Density        string
	FontDPI        string
	ScreenSize     string
	Storage        string
	IME            string
	UID            string
	BatteryCap     string
	PluginInfo     string
}

type QSecEstProfile struct {
	PackageName string
	Version     string
	Code        string
	EpochMS     int64
	RandomSeed  string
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

func MMKVValues() map[string]string {
	return map[string]string{
		"o3_switch_Xwid":           "1",
		"o3_xwid_switch":           "1",
		"DeviceToken-qimei36-V001": "",
		"MQQ_SP_DEVICETOKEN_DID_DEVICEIDUUID_202207072241": DefaultDeviceUUID,
		"write1-wvuuid-V001":                               DefaultWVUUID,
		"DeviceToken-APN-V001":                             "-1",
		"DeviceToken-TuringCache-V001":                     "-1",
		"DeviceToken-MAC-ADR-V001":                         "-1",
		"DeviceToken-wifissid-V001":                        "-1",
		"USB-ST-20231221":                                  "mtp,adb",
		"SIM-ST-20231221":                                  "0",
		"kO3WhiteCmdListKey":                               "",
		"TuringRiskID-TuringCache-20230511":                "",
		"SensorList-20231221":                              DefaultTimeMD5Hex,
		"FONT-LIST-20231221":                               DefaultTimeMD5Hex,
		"DeviceToken-oaid-V001":                            "",
		"DeviceToken-MODEL-XX-V001":                        "",
		"DeviceToken-ANDROID-ID-V001":                      "",
		"SDCRAD-INFO-20231221":                             "-1",
		"LOCKGUARD-INFO-20231221":                          "1",
		"ASSIST-ST-20231221":                               "1",
		"ASSIST-LIST-20231221":                             "[]",
		"ASSIST-OPENED-20231221":                           "[]",
		"SYSTEM_STARTTIME-20240104":                        "1673390376000",
	}
}

func QSecMMKVValues() map[string]string {
	return map[string]string{
		"kO3WhiteCmdListKey":              "",
		"o3_switch_XXSignPerfTest":        "",
		"SensorList-20231221":             DefaultTimeMD5Hex,
		"USB-ST-20231221":                 "mtp,adb",
		"SIM-ST-20231221":                 "0",
		"FONT-LIST-20231221":              DefaultTimeMD5Hex,
		"SDCRAD-INFO-20231221":            "-1",
		"LOCKGUARD-INFO-20231221":         "1",
		"ASSIST-LIST-20231221":            "[]",
		"ASSIST-OPENED-20231221":          "[]",
		"ASSIST-ST-20231221":              "1",
		"SYSTEM_STARTTIME-20240104":       "1673379024581",
		"bootrecord@202407251547":         "",
		"QSEC.P.CONFIG.module.20240618":   "0",
		"QSEC.P.CONFIG.datatype.20240618": "0",
		"QSEC.P.CONFIG.rule.20240618":     "0",
		"QSEC.P.CONFIG.gap.20240627":      "0",
		"HighReliabilityReporterCache":    "",
		"ASSIST-LIST-20241209":            "[]",
		"ASSIST-OPENED-20241209":          "[]",
	}
}

func MMKVValue(key string) string {
	value, _ := LookupMMKVValue(key)
	return value
}

func LookupMMKVValue(key string) (string, bool) {
	value, ok := MMKVValues()[key]
	return value, ok
}

func QSecMMKVValue(key string) string {
	value, _ := LookupQSecMMKVValue(key)
	return value
}

func LookupQSecMMKVValue(key string) (string, bool) {
	value, ok := QSecMMKVValues()[key]
	return value, ok
}

func TimeMD5Hex(epochMS int64) string {
	if epochMS <= 0 {
		return ""
	}
	sum := md5.Sum([]byte(strconv.FormatInt(epochMS, 10)))
	return hex.EncodeToString(sum[:])
}

func MMKVSystemStartTime(epochMS int64) string {
	if epochMS <= 0 {
		return ""
	}
	return strconv.FormatInt(epochMS-MMKVStartOffsetMS, 10)
}

func QSecSystemStartTime(epochMS int64) string {
	if epochMS <= 0 {
		return ""
	}
	return strconv.FormatInt(epochMS-QSecStartOffsetMS, 10)
}

func DeepSleepCheckResult(randomSeed string) string {
	if strings.TrimSpace(randomSeed) == "" {
		return "0.05"
	}
	sum := sha256.Sum256([]byte("DeepSleepDetector:" + randomSeed))
	value := int(sum[0])%90 + 10
	return fmt.Sprintf("%.3g", float64(value)/1000.0)
}

func SystemValues() map[string]string {
	return map[string]string{
		"user.locale":          "zh-CN",
		"http.agent":           "Dalvik/2.1.0 (Linux; U; Android 12.0.0; 114514 Build/O11019)",
		"java.vm.version":      "2.1.0",
		"os.version":           "3.18.79",
		"persist.sys.timezone": "-1",
		"java.runtime.version": "0.9",
		"java.boot.class.path": "/system/framework/core-oj.jar:/system/framework/core-libart.jar:/system/framework/conscrypt.jar:/system/frameworkhttp.jar:/system/framework/bouncycastle.jar:/system/framework/apache-xml.jar:/system/framework/legacy-test.jar:/system/framework/ext.jar:/system/framework/framework.jar:/system/framework/telephony-common.jar:/system/frameworkoip-common.jar:/system/framework/ims-common.jar:/system/framework/org.apache.http.legacy.boot.jar:/system/framework/android.hidl.base-V1.0-java.jar:/system/framework/android.hidl.manager-V1.0-java.jar:/system/framework/mediatek-common.jar:/system/framework/mediatek-framework.jar:/system/framework/mediatek-telephony-common.jar:/system/framework/mediatek-telephony-base.jar:/system/framework/mediatek-ims-common.jar:/system/framework/mediatek-telecom-common.jar:/system/framework/mediatek-cta.jar",
	}
}

func SystemValue(key string) string {
	value, _ := LookupSystemValue(key)
	return value
}

func LookupSystemValue(key string) (string, bool) {
	value, ok := SystemValues()[key]
	return value, ok
}
