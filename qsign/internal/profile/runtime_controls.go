package profile

import (
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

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
		"ro.boot.verifiedbootstate":       "green",
		"ro.soc.model":                    "SM8150",
		"ro.soc.id":                       "",
		"ro.product.model":                "MI 9",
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

func RuntimeProcMounts() []byte {
	block := strings.Join([]string{
		"/dev/block/dm-0 / erofs ro,seclabel,relatime,user_xattr,acl,cache_strategy=readaround 0 0",
		"tmpfs /dev tmpfs rw,seclabel,nosuid,relatime,size=3797004k,nr_inodes=949251,mode=755 0 0",
		"devpts /dev/pts devpts rw,seclabel,relatime,mode=600,ptmxmode=000 0 0",
		"proc /proc proc rw,relatime,gid=3009,hidepid=2 0 0",
		"sysfs /sys sysfs rw,seclabel,relatime 0 0",
		"selinuxfs /sys/fs/selinux selinuxfs rw,relatime 0 0",
		"tmpfs /mnt tmpfs rw,seclabel,nosuid,nodev,noexec,relatime,size=3797004k,nr_inodes=949251,mode=755,gid=1000 0 0",
		"tmpfs /mnt/installer tmpfs rw,seclabel,nosuid,nodev,noexec,relatime,size=3797004k,nr_inodes=949251,mode=755,gid=1000 0 0",
		"tmpfs /mnt/androidwritable tmpfs rw,seclabel,nosuid,nodev,noexec,relatime,size=3797004k,nr_inodes=949251,mode=755,gid=1000 0 0",
		"/dev/block/sda19 /metadata ext4 rw,seclabel,nosuid,nodev,noatime,discard,data=ordered 0 0",
		"/dev/block/dm-2 /product erofs ro,seclabel,relatime,user_xattr,acl,cache_strategy=readaround 0 0",
		"/dev/block/dm-4 /system_ext erofs ro,seclabel,relatime,user_xattr,acl,cache_strategy=readaround 0 0",
		"/dev/block/dm-1 /vendor erofs ro,seclabel,relatime,user_xattr,acl,cache_strategy=readaround 0 0",
		"/dev/block/dm-3 /odm erofs ro,seclabel,relatime,user_xattr,acl,cache_strategy=readaround 0 0",
		"tmpfs /apex tmpfs rw,seclabel,nosuid,nodev,noexec,relatime,size=3797004k,nr_inodes=949251,mode=755 0 0",
		"tmpfs /linkerconfig tmpfs rw,seclabel,nosuid,nodev,noexec,relatime,size=3797004k,nr_inodes=949251,mode=755 0 0",
		"none /dev/blkio cgroup rw,nosuid,nodev,noexec,relatime,blkio 0 0",
		"none /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime 0 0",
		"none /dev/cpuctl cgroup rw,nosuid,nodev,noexec,relatime,cpu 0 0",
		"none /dev/cpuset cgroup rw,nosuid,nodev,noexec,relatime,cpuset,noprefix,release_agent=/sbin/cpuset_release_agent 0 0",
		"none /dev/memcg cgroup rw,nosuid,nodev,noexec,relatime,memory 0 0",
		"none /dev/stune cgroup rw,nosuid,nodev,noexec,relatime,schedtune 0 0",
		"tracefs /sys/kernel/tracing tracefs rw,seclabel,relatime,gid=3012 0 0",
		"binder /dev/binderfs binder rw,relatime,max=1048576,stats=global 0 0",
		"bpf /sys/fs/bpf bpf rw,nosuid,nodev,noexec,relatime 0 0",
		"pstore /sys/fs/pstore pstore rw,seclabel,nosuid,nodev,noexec,relatime 0 0",
		"/dev/block/bootdevice/by-name/modem /vendor/firmware_mnt vfat ro,context=u:object_r:firmware_file:s0,relatime,gid=1000,fmask=0337,dmask=0227,codepage=437,iocharset=iso8859-1,shortname=lower,errors=remount-ro 0 0",
		"/dev/block/bootdevice/by-name/dsp /vendor/dsp ext4 ro,seclabel,nosuid,nodev,relatime,data=ordered 0 0",
		"/dev/block/bootdevice/by-name/persist /mnt/vendor/persist ext4 rw,seclabel,nosuid,nodev,noatime,data=ordered 0 0",
		"/dev/block/bootdevice/by-name/bluetooth /vendor/bt_firmware vfat ro,context=u:object_r:bt_firmware_file:s0,relatime,uid=1002,gid=3002,fmask=0337,dmask=0227,codepage=437,iocharset=iso8859-1,shortname=lower,errors=remount-ro 0 0",
		"/dev/block/bootdevice/by-name/userdata /data f2fs rw,lazytime,seclabel,nosuid,nodev,noatime,background_gc=sync,gc_merge,discard,no_heap,user_xattr,inline_xattr,acl,inline_data,inline_dentry,flush_merge,extent_cache,mode=adaptive,active_logs=6,alloc_mode=default,checkpoint_merge,fsync_mode=nobarrier,atgc,discard_unit=block,memory=normal 0 0",
		"/dev/block/loop7 /apex/com.android.tzdata@340090000 ext4 ro,dirsync,seclabel,nodev,noatime 0 0",
		"/dev/block/loop7 /apex/com.android.tzdata ext4 ro,dirsync,seclabel,nodev,noatime 0 0",
		"/dev/block/bootdevice/by-name/userdata /data/user/0 f2fs rw,lazytime,seclabel,nosuid,nodev,noatime,background_gc=sync,gc_merge,discard,no_heap,user_xattr,inline_xattr,acl,inline_data,inline_dentry,flush_merge,extent_cache,mode=adaptive,active_logs=6,alloc_mode=default,checkpoint_merge,fsync_mode=nobarrier,atgc,discard_unit=block,memory=normal 0 0",
		"/data/media /storage/emulated fuse rw,lazytime,nosuid,nodev,noexec,noatime,user_id=0,group_id=0,allow_other 0 0",
		"/data/media /storage/emulated/0/Android/data sdcardfs rw,nosuid,nodev,noexec,noatime,fsuid=1023,fsgid=1023,gid=1015,multiuser,mask=6,derive_gid,default_normal,unshared_obb 0 0",
		"/data/media /storage/emulated/0/Android/obb sdcardfs rw,nosuid,nodev,noexec,noatime,fsuid=1023,fsgid=1023,gid=1015,multiuser,mask=6,derive_gid,default_normal,unshared_obb 0 0",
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
		return []byte("1785600\n"), true
	case "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_min_freq":
		return []byte("576000\n"), true
	case "/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq":
		return []byte("1785600\n"), true
	case "/sys/devices/system/cpu/online", "/sys/devices/system/cpu/present", "/sys/devices/system/cpu/possible":
		return []byte("0-7\n"), true
	case "/sys/devices/system/cpu/offline", "/sys/devices/system/cpu/isolated", "/sys/devices/system/cpu/core_ctl_isolated":
		return []byte("\n"), true
	case "/sys/devices/system/cpu/kernel_max":
		return []byte("7\n"), true
	case "/sys/devices/system/cpu/modalias":
		return []byte("cpu:type:aarch64\n"), true
	default:
		if strings.HasPrefix(path, "/sys/devices/system/cpu/cpu") && strings.Contains(path, "/cpufreq/") {
			switch {
			case strings.HasSuffix(path, "/cpuinfo_max_freq"), strings.HasSuffix(path, "/scaling_cur_freq"), strings.HasSuffix(path, "/scaling_max_freq"):
				return []byte("1785600\n"), true
			case strings.HasSuffix(path, "/cpuinfo_min_freq"), strings.HasSuffix(path, "/scaling_min_freq"):
				return []byte("576000\n"), true
			case strings.HasSuffix(path, "/scaling_governor"):
				return []byte("schedutil\n"), true
			case strings.HasSuffix(path, "/related_cpus"), strings.HasSuffix(path, "/affected_cpus"):
				return []byte("0 1 2 3\n"), true
			}
		}
		if strings.HasPrefix(path, "/sys/devices/system/cpu/cpu") && strings.HasSuffix(path, "/online") {
			return []byte("1\n"), true
		}
		return nil, false
	}
}
