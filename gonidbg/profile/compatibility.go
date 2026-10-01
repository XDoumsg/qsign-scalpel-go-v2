// Package profile supplies the fixed guest compatibility model shared by gonidbg
// and qsign. It never probes the host. These historical fixture values are not
// evidence of a real retail device: Android 8 / SDK 26 coexist with TKQ1 / MIUI14,
// taro / SM8150 / MOLY identifiers and newer ARM CPU parts. Preserve those
// compatibility inputs until an explicit, verified replacement model is supplied.
package profile

import (
	"strconv"
	"strings"
)

const (
	PackageUID                  = int32(10272)
	DefaultPID                  = 20019
	DefaultPPID                 = 2032
	ReportAndroidOS             = "8.0"
	ReportBrand                 = "Redmi"
	ReportModel                 = "23013RK75C"
	BuildSDKInt                 = int32(26)
	ApplicationTargetSDKVersion = int32(29)
)

// HTTPAgent derives Java's user agent from the same advertised release/model
// as Android properties. It does not establish retail-device authenticity.
func HTTPAgent() string {
	return "Dalvik/2.1.0 (Linux; U; Android " + ReportAndroidOS + "; " + ReportModel + " Build/" + AndroidProperties()["ro.build.id"] + ")"
}

// Uname returns the six Linux utsname fields by value, so callers cannot mutate
// the shared model. The gonidbg suffix explicitly identifies this synthetic guest.
func Uname() [6]string {
	return [6]string{"Linux", "localhost", "4.14.117-gonidbg", "#1 SMP PREEMPT", "aarch64", "localdomain"}
}

// AndroidProperties describes a synthetic compatibility profile, not a verified
// retail device build. Unknown security patch metadata stays empty rather than
// inventing a patch date. SDK 26 / Android 8.0 remains the compatibility baseline.
func AndroidProperties() map[string]string {
	return map[string]string{
		"ro.build.id":                     "TKQ1.220905.001",
		"ro.build.display.id":             "TKQ1.220905.001 release-keys",
		"ro.product.device":               "mondrian",
		"ro.product.name":                 "mondrian",
		"ro.product.board":                "taro",
		"ro.product.manufacturer":         "Xiaomi",
		"ro.product.brand":                ReportBrand,
		"ro.bootloader":                   "unknown",
		"persist.sys.timezone":            "Asia/Shanghai",
		"ro.hardware":                     "qcom",
		"ro.product.cpu.abilist":          "arm64-v8a,armeabi-v7a,armeabi",
		"ro.build.version.incremental":    "V14.0.18.0.CNMLGB",
		"ro.build.version.release":        ReportAndroidOS,
		"ro.build.version.sdk":            strconv.Itoa(int(BuildSDKInt)),
		"ro.build.version.base_os":        "",
		"ro.boot.container":               "",
		"ro.vendor.build.fingerprint":     "",
		"ro.build.expect.bootloader":      "",
		"ro.build.expect.baseband":        "",
		"ro.build.version.security_patch": "",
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
		"ro.build.description":            "mondrian-user " + ReportAndroidOS + " TKQ1.220905.001 release-keys",
		"ro.product.locale":               "zh-CN",
		"ro.build.flavor":                 "full_miui_64-user",
		"ro.config.ringtone":              "Ring_Synth_04.ogg",
		"ro.recovery_id":                  "0x11451419",
		"gsm.version.baseband":            "MOLY.LR12A.R3.MP.V79.P10",
		"ro.boot.verifiedbootstate":       "green",
		"ro.soc.model":                    "SM8150",
		"ro.soc.id":                       "",
		"ro.product.model":                ReportModel,
	}
}

func CPUInfo() []byte {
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
