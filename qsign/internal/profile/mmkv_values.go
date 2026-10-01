package profile

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	guestprofile "github.com/sisi0318/gonidbg/profile"
	"strconv"
	"strings"
)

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
		"o3_sign_duration_20251016":                        "100",
		"o3_sign_enable_20251016":                          "1",
		"o3_sign_sample_20251016":                          "9000",
		"v_c_d_t_t_202521291719":                           "3",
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
		"yyb_token_202507301625_1":        "",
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
	if value, ok := QSecMMKVValues()[key]; ok {
		return value, true
	}
	// 9.3.70 libfekit asks for numbered feature switches that are not stored as
	// literal strings. An absent MMKV entry is empty, same as o3_switch_XXSignPerfTest.
	if strings.HasPrefix(key, "o3_switch_") {
		return "", true
	}
	return "", false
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
		"http.agent":           guestprofile.HTTPAgent(),
		"java.vm.version":      "2.1.0",
		"os.version":           guestprofile.Uname()[2],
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
