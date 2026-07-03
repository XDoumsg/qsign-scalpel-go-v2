package jni

import (
	"strconv"

	"github.com/sisi0318/gonidbg/dvm"

	"qsign/internal/profile"
)

func registerDtcHandlers(r *Registry) {
	dtc := profile.DefaultDTCProfile()
	r.RegisterStaticObject("com/tencent/mobileqq/fe/utils/DeepSleepDetector->getCheckResult()Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: profile.DeepSleepCheckResult(randomSeed(ctx))}
	})
	r.RegisterStaticVoid("com/tencent/mobileqq/fe/utils/DeepSleepDetector->stopCheck()V", func(ctx *CallContext) {})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getPropSafe(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		value := propValue(ctx, ctx.Args.GetStringArg(0))
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: value}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->mmKVValue(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		value := mmkvValue(ctx, ctx.Args.GetStringArg(0), false)
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: value}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->mmQsecKVValue(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		value := mmkvValue(ctx, ctx.Args.GetStringArg(0), true)
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: value}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->mmQsecKVValueBytes(Ljava/lang/String;)[B", func(ctx *CallContext) *dvm.Object {
		values := bytesMapGlobal(ctx, "mmKVQsecBytes")
		value := values[ctx.Args.GetStringArg(0)]
		if value == nil {
			value = []byte{}
		}
		return &dvm.Object{Class: ctx.VM.ResolveClass("[B"), Value: value}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getAppVersionName(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: dtcEmptyKeyValue(ctx, "getAppVersionName", version(ctx))}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getAppVersionCode(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: dtcEmptyKeyValue(ctx, "getAppVersionCode", qsecAppCode(ctx))}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getAppInstallTime(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: dtcEmptyKeyValue(ctx, "getAppInstallTime", profile.DTCAppInstallTime(epochMS(ctx)))}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getDensity(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: dtcEmptyKeyValue(ctx, "getDensity", dtc.Density)}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getFontDpi(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: dtcEmptyKeyValue(ctx, "getFontDpi", dtc.FontDPI)}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getScreenSize(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: dtc.ScreenSize}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getStorage(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: dtc.Storage}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getNetworkInterfaceNames()Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: "rmnet_data0,dummy0,wlan0,lo"}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getBluetoothInfo()Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: ""}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getLoginUins(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: qsecConfigValue(ctx, "uin")}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getDisplayInfo(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: ""}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getAndroidID(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: androidIDRaw(ctx)}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->systemGetSafe(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: systemValue(ctx, ctx.Args.GetStringArg(0))}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getIME(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: dtc.IME}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getUid(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		uid := dtc.UID
		if value := runtimeUID(ctx); value > 0 {
			uid = strconv.Itoa(int(value))
		}
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: uid}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getApkPath(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: apkPath(ctx)}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getBatteryCap(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: dtc.BatteryCap}
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/app/Dtc->getPluginInfo(Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: dtc.PluginInfo}
	})
	r.RegisterStaticVoid("com/tencent/mobileqq/dt/app/Dtc->mmKVSaveValue(Ljava/lang/String;Ljava/lang/String;)V", func(ctx *CallContext) {
		setGlobal(ctx, ctx.Args.GetStringArg(0), ctx.Args.GetStringArg(1))
	})
	r.RegisterStaticVoid("com/tencent/mobileqq/dt/app/Dtc->saveList(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V", func(ctx *CallContext) {})
	r.RegisterStaticVoid("com/tencent/mobileqq/dt/app/Dtc->mmKVQsecSaveValue(Ljava/lang/String;Ljava/lang/String;)V", func(ctx *CallContext) {
		key := ctx.Args.GetStringArg(0)
		value := ctx.Args.GetStringArg(1)
		values := stringMapGlobal(ctx, "mmKVQsec")
		values[key] = value
		setGlobal(ctx, "mmKVQsec", values)
	})
	r.RegisterStaticVoid("com/tencent/mobileqq/dt/app/Dtc->mmKVQsecSaveValue(Ljava/lang/String;[B)V", func(ctx *CallContext) {
		key := ctx.Args.GetStringArg(0)
		value := []byte{}
		if obj := ctx.Args.GetObjectArg(1); obj != nil {
			value, _ = obj.Value.([]byte)
		}
		values := bytesMapGlobal(ctx, "mmKVQsecBytes")
		copied := make([]byte, len(value))
		copy(copied, value)
		values[key] = copied
		setGlobal(ctx, "mmKVQsecBytes", values)
	})
	r.RegisterStaticBoolean("com/tencent/mobileqq/dt/app/Dtc->hasDoItOnceDaily(Ljava/lang/String;)Z", func(ctx *CallContext) bool {
		return true
	})
}

func propValue(ctx *CallContext, key string) string {
	if value, ok := profile.LookupAndroidProperty(key); ok {
		return value
	}
	throwUnsupported(ctx, "Not support prop:"+key)
	return ""
}

func mmkvValue(ctx *CallContext, key string, qsec bool) string {
	switch key {
	case "DeviceToken-qimei36-V001":
		if value, ok := stringGlobal(ctx, "qimei36"); ok {
			return value
		}
		if ctx != nil && ctx.State != nil {
			return ctx.State.Qimei36
		}
	case "o3_switch_Xwid", "o3_xwid_switch":
		if value, ok := stringGlobal(ctx, "o3_switch_Xwid"); ok {
			return value
		}
	case "MQQ_SP_DEVICETOKEN_DID_DEVICEIDUUID_202207072241":
		if value, ok := stringGlobal(ctx, key); ok {
			return value
		}
		if seed := randomSeed(ctx); seed != "" {
			return profile.DeterministicUUID("mmkv-device-uuid:"+seed) + "|" + version(ctx)
		}
		return profile.DefaultDeviceUUID + "|" + version(ctx)
	case "write1-wvuuid-V001":
		if value, ok := stringGlobal(ctx, key); ok {
			return value
		}
		if seed := randomSeed(ctx); seed != "" {
			return profile.DeterministicUUID("mmkv-wvuuid:" + seed)
		}
	case "SensorList-20231221", "FONT-LIST-20231221":
		if value := profile.TimeMD5Hex(epochMS(ctx)); value != "" {
			return value
		}
	case "SYSTEM_STARTTIME-20240104":
		if qsec {
			if value := profile.QSecSystemStartTime(epochMS(ctx)); value != "" {
				return value
			}
			break
		}
		if value := profile.MMKVSystemStartTime(epochMS(ctx)); value != "" {
			return value
		}
	}
	if qsec {
		if value, ok := profile.LookupQSecMMKVValue(key); ok {
			return value
		}
		throwUnsupported(ctx, "不支持的mmQsecKVValue key: "+key)
		return ""
	}
	if value, ok := profile.LookupMMKVValue(key); ok {
		return value
	}
	throwUnsupported(ctx, "Not support mmKVValue:"+key)
	return ""
}

func systemValue(ctx *CallContext, key string) string {
	if value, ok := profile.LookupSystemValue(key); ok {
		return value
	}
	throwUnsupported(ctx, "Not support systemGetSafe:"+key)
	return ""
}

func dtcEmptyKeyValue(ctx *CallContext, name string, value string) string {
	if key := ctx.Args.GetStringArg(0); key != "empty" {
		throwUnsupported(ctx, "Not support "+name+":"+key)
		return ""
	}
	return value
}

func stringGlobal(ctx *CallContext, key string) (string, bool) {
	value, ok := getGlobal(ctx, key)
	if !ok {
		return "", false
	}
	switch typed := value.(type) {
	case string:
		return typed, true
	case []byte:
		return string(typed), true
	default:
		return "", false
	}
}

func epochMS(ctx *CallContext) int64 {
	if ctx == nil || ctx.State == nil {
		return 0
	}
	return ctx.State.EpochMS
}

func randomSeed(ctx *CallContext) string {
	if ctx == nil || ctx.State == nil {
		return ""
	}
	return ctx.State.RandomSeed
}
