package runtime

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/emulator"
	"qsign/internal/profile"
	"qsign/internal/qq"
	"qsign/internal/sign"
)

func patchExecutableMemcpyPayload(data []byte) bool {
	patched := false
	for i := 0; i+4 <= len(data); i += 4 {
		if isARM64STRB(data[i : i+4]) {
			copy(data[i:i+4], []byte{0x1f, 0x20, 0x03, 0xd5})
			patched = true
		}
	}
	return patched
}

func isARM64STRB(raw []byte) bool {
	if len(raw) < 4 {
		return false
	}
	word := uint32(raw[0]) | uint32(raw[1])<<8 | uint32(raw[2])<<16 | uint32(raw[3])<<24
	switch {
	case word&0xff000000 == 0x39000000: // STRB (unsigned immediate)
		return true
	case word&0xff200c00 == 0x38000000: // STRB (unscaled/pre-index/post-index)
		return true
	case word&0xffe00c00 == 0x38200000: // STRB (register)
		return true
	default:
		return false
	}
}

func (r *QSecRuntime) InitFEKit() error {
	defer r.beginMemoryPatternStage("init")()
	if _, ok := r.Global.Get("fekit"); ok {
		return nil
	}
	uin := fmt.Sprintf("%d", r.Env.UIN)
	if r.Env.UIN == 0 {
		uin = "0"
	}
	r.Global.Set("uin", uin)
	if _, ok := r.Global.Get("FEBound"); !ok {
		r.Global.Set("FEBound", true)
	}

	if err := r.InitSafeMode(false); err != nil {
		return err
	}

	contextRef := r.NewObjectRef("android/content/Context", nil, true)
	loggerRef := r.NewObjectRef("com/tencent/mobileqq/fe/IFEKitLog", nil, false)
	if err := r.InitDtnContext(contextRef); err != nil {
		return err
	}

	if err := r.InitDtnLog(contextRef, loggerRef); err != nil {
		return err
	}

	r.Global.Set("call", "initUin")
	if err := r.QSecDoSomething(contextRef); err != nil {
		return err
	}
	if err := r.InitDtnUin("0"); err != nil {
		return err
	}

	if err := r.SetChannelProxy(r.NewObjectRef("com/tencent/mobileqq/channel/ChannelProxy", nil, false)); err != nil {
		return err
	}
	if err := r.SetCmdWhiteListChangeCallback(r.NewObjectRef("com/tencent/mobileqq/channel/ChannelProxy", nil, false)); err != nil {
		return err
	}

	if err := r.InitReport(); err != nil {
		return err
	}
	if _, err := r.Emu.RunThreadSlices(r.threadSlices(initThreadSlices)); err != nil {
		return err
	}
	return nil
}

func (r *QSecRuntime) QSecDoSomething(contextRef dvm.Ref) error {
	if r == nil || r.Emu == nil {
		return nil
	}
	if contextRef == 0 {
		contextRef = r.NewObjectRef("android/content/Context", nil, true)
	}
	qsecRef := r.NewObjectRef("com/tencent/mobileqq/qsec/qsecurity/QSec", nil, true)
	_, err := r.Emu.CallNativeInstance(
		qsecRef,
		"com/tencent/mobileqq/qsec/qsecurity/QSec",
		"doSomething",
		"(Landroid/content/Context;I)I",
		emulator.ArgRef(contextRef),
		emulator.ArgInt(1),
	)
	return err
}

func (r *QSecRuntime) InitDtnLog(contextRef dvm.Ref, loggerRef dvm.Ref) error {
	if r == nil || r.Emu == nil {
		return nil
	}
	if contextRef == 0 {
		contextRef = r.NewObjectRef("android/content/Context", nil, true)
	}
	if loggerRef == 0 {
		loggerRef = r.NewObjectRef("com/tencent/mobileqq/fe/IFEKitLog", nil, false)
	}
	dtnRef := r.NewObjectRef("com/tencent/mobileqq/dt/Dtn", nil, true)
	if r.Emu.HasNativeMethod("com/tencent/mobileqq/dt/Dtn", "initLog", "(Lcom/tencent/mobileqq/fe/IFEKitLog;)V") {
		if _, err := r.Emu.CallNativeInstance(
			dtnRef,
			"com/tencent/mobileqq/dt/Dtn",
			"initLog",
			"(Lcom/tencent/mobileqq/fe/IFEKitLog;)V",
			emulator.ArgRef(loggerRef),
		); err == nil {
			return nil
		}
	}
	_, err := r.Emu.CallNativeInstance(
		dtnRef,
		"com/tencent/mobileqq/dt/Dtn",
		"initNativeLog",
		"(Landroid/content/Context;Lcom/tencent/mobileqq/fe/IFEKitLog;)V",
		emulator.ArgRef(contextRef),
		emulator.ArgRef(loggerRef),
	)
	return err
}

func (r *QSecRuntime) InitDtnContext(contextRef dvm.Ref) error {
	if r == nil || r.Emu == nil {
		return nil
	}
	if contextRef == 0 {
		contextRef = r.NewObjectRef("android/content/Context", nil, true)
	}
	dtnRef := r.NewObjectRef("com/tencent/mobileqq/dt/Dtn", nil, true)
	if r.Emu.HasNativeMethod("com/tencent/mobileqq/dt/Dtn", "initContext", "(Landroid/content/Context;)V") {
		if _, err := r.Emu.CallNativeInstance(
			dtnRef,
			"com/tencent/mobileqq/dt/Dtn",
			"initContext",
			"(Landroid/content/Context;)V",
			emulator.ArgRef(contextRef),
		); err == nil {
			return nil
		}
	}
	filesDir := profile.DtnFilesDir(r.Env.PackageName())
	if r.Emu.HasNativeMethod("com/tencent/mobileqq/dt/Dtn", "initContext", "(Landroid/content/Context;Ljava/lang/String;)V") {
		if _, err := r.Emu.CallNativeInstance(
			dtnRef,
			"com/tencent/mobileqq/dt/Dtn",
			"initContext",
			"(Landroid/content/Context;Ljava/lang/String;)V",
			emulator.ArgRef(contextRef),
			emulator.ArgString(filesDir),
		); err == nil {
			return nil
		}
	}
	_, err := r.Emu.CallNativeInstance(
		dtnRef,
		"com/tencent/mobileqq/dt/Dtn",
		"initNativeContext",
		"(Landroid/content/Context;Ljava/lang/String;)V",
		emulator.ArgRef(contextRef),
		emulator.ArgString(filesDir),
	)
	return err
}

func (r *QSecRuntime) InitDtnUin(uin string) error {
	if r == nil || r.Emu == nil {
		return nil
	}
	dtnRef := r.NewObjectRef("com/tencent/mobileqq/dt/Dtn", nil, true)
	_, err := r.Emu.CallNativeInstance(
		dtnRef,
		"com/tencent/mobileqq/dt/Dtn",
		"initUin",
		"(Ljava/lang/String;)V",
		emulator.ArgString(uin),
	)
	return err
}

func (r *QSecRuntime) InitReport() error {
	if r == nil || r.Emu == nil {
		return nil
	}
	channelRef := r.NewObjectRef("com/tencent/mobileqq/channel/ChannelManager", nil, true)
	if r.Emu.HasNativeMethod("com/tencent/mobileqq/channel/ChannelManager", "initReport", "()V") {
		if _, err := r.Emu.CallNativeInstance(
			channelRef,
			"com/tencent/mobileqq/channel/ChannelManager",
			"initReport",
			"()V",
		); err == nil {
			return nil
		}
	}
	if r.Emu.HasNativeMethod("com/tencent/mobileqq/channel/ChannelManager", "initReport", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V") {
		if _, err := r.Emu.CallNativeInstance(
			channelRef,
			"com/tencent/mobileqq/channel/ChannelManager",
			"initReport",
			"(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
			emulator.ArgString(r.Env.Qua()),
			emulator.ArgString(profile.ReportVersion),
			emulator.ArgString(profile.ReportAndroidOS),
			emulator.ArgString(profile.ReportDevice()),
			emulator.ArgString(r.Env.Qimei36),
			emulator.ArgString(r.Env.GUID),
		); err == nil {
			return nil
		}
	}
	if !r.Emu.HasNativeMethod("com/tencent/mobileqq/channel/ChannelManager", "initReport", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V") {
		return nil
	}
	_, err := r.Emu.CallNativeInstance(
		channelRef,
		"com/tencent/mobileqq/channel/ChannelManager",
		"initReport",
		"(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
		emulator.ArgString(r.Env.Qua()),
		emulator.ArgString(profile.ReportVersion),
		emulator.ArgString(profile.ReportAndroidOS),
		emulator.ArgString(profile.ReportDevice()),
	)
	return err
}

func (r *QSecRuntime) SetChannelProxy(proxyRef dvm.Ref) error {
	if r == nil || r.Emu == nil {
		return nil
	}
	if proxyRef == 0 {
		proxyRef = r.NewObjectRef("com/tencent/mobileqq/channel/ChannelProxy", nil, true)
	}
	channelRef := r.NewObjectRef("com/tencent/mobileqq/channel/ChannelManager", nil, true)
	_, err := r.Emu.CallNativeInstance(
		channelRef,
		"com/tencent/mobileqq/channel/ChannelManager",
		"setChannelProxy",
		"(Lcom/tencent/mobileqq/channel/ChannelProxy;)V",
		emulator.ArgRef(proxyRef),
	)
	return err
}

func (r *QSecRuntime) SetCmdWhiteListChangeCallback(proxyRef dvm.Ref) error {
	if r == nil || r.Emu == nil {
		return nil
	}
	if proxyRef == 0 {
		proxyRef = r.NewObjectRef("com/tencent/mobileqq/channel/ChannelProxy", nil, true)
	}
	channelRef := r.NewObjectRef("com/tencent/mobileqq/channel/ChannelManager", nil, true)
	_, err := r.Emu.CallNativeInstance(
		channelRef,
		"com/tencent/mobileqq/channel/ChannelManager",
		"setCmdWhiteListChangeCallback",
		"(Lcom/tencent/mobileqq/fe/CmdWhiteListChangeCallback;)V",
		emulator.ArgRef(proxyRef),
	)
	return err
}

func (r *QSecRuntime) Sign(req sign.Request) (*sign.Result, error) {
	defer r.beginMemoryPatternStage("sign")()
	r.Global.Set("call", "sign")
	if _, err := r.Emu.RunThreadSlices(r.threadSlices(preSignThreadSlices)); err != nil {
		return nil, err
	}
	qsecRef := r.NewObjectRef("com/tencent/mobileqq/qsec/qsecurity/QSec", nil, true)
	signRef := r.NewObjectRef("com/tencent/mobileqq/sign/QQSecuritySign", nil, true)
	seq := make([]byte, 4)
	binary.BigEndian.PutUint32(seq, uint32(req.Seq))
	ret, err := r.Emu.CallNativeInstance(
		signRef,
		"com/tencent/mobileqq/sign/QQSecuritySign",
		"getSign",
		"(Lcom/tencent/mobileqq/qsec/qsecurity/QSec;Ljava/lang/String;Ljava/lang/String;[B[BLjava/lang/String;)Lcom/tencent/mobileqq/sign/QQSecuritySign$SignResult;",
		emulator.ArgRef(qsecRef),
		emulator.ArgString(req.Qua),
		emulator.ArgString(req.Cmd),
		emulator.ArgBytes(req.Buffer),
		emulator.ArgBytes(seq),
		emulator.ArgString(req.UIN),
	)
	if err != nil {
		return nil, err
	}
	if _, err := r.Emu.RunThreadSlices(r.threadSlices(postSignThreadSlices)); err != nil {
		return nil, err
	}
	obj := r.Emu.NativeObject(ret)
	if obj == nil {
		return nil, fmt.Errorf("getSign returned null")
	}
	result, ok := obj.Value.(*sign.Result)
	if !ok {
		return nil, fmt.Errorf("getSign returned unexpected object %T", obj.Value)
	}
	return result, nil
}

func (r *QSecRuntime) RequestToken() error {
	defer r.beginMemoryPatternStage("request-token")()
	if r == nil || r.Emu == nil {
		return nil
	}
	signRef := r.NewObjectRef("com/tencent/mobileqq/sign/QQSecuritySign", nil, true)
	_, err := r.Emu.CallNativeInstance(
		signRef,
		"com/tencent/mobileqq/sign/QQSecuritySign",
		"requestToken",
		"()V",
	)
	return err
}

func (r *QSecRuntime) InitSafeMode(safe bool) error {
	if r == nil || r.Emu == nil {
		return nil
	}
	signRef := r.NewObjectRef("com/tencent/mobileqq/sign/QQSecuritySign", nil, true)
	_, err := r.Emu.CallNativeInstance(
		signRef,
		"com/tencent/mobileqq/sign/QQSecuritySign",
		"initSafeMode",
		"(Z)V",
		emulator.ArgBool(safe),
	)
	return err
}

func (r *QSecRuntime) Energy(req qq.EnergyRequest) ([]byte, error) {
	defer r.beginMemoryPatternStage("energy")()
	r.Global.Set("call", "energy")
	ref := r.NewObjectRef("com/tencent/mobileqq/qsec/qsecdandelionsdk/Dandelion", nil, true)
	ret, err := r.Emu.CallNativeInstance(
		ref,
		"com/tencent/mobileqq/qsec/qsecdandelionsdk/Dandelion",
		"energy",
		"(Ljava/lang/Object;Ljava/lang/Object;)[B",
		emulator.ArgString(req.Data),
		emulator.ArgBytes(req.Salt),
	)
	if err != nil {
		return nil, err
	}
	return r.nativeByteResult(ret, "Dandelion.energy")
}

func (r *QSecRuntime) OnNativeReceive(cmd string, data []byte, callbackID int64) error {
	defer r.beginMemoryPatternStage("native-receive")()
	if r == nil || r.Emu == nil {
		return nil
	}
	ref := r.NewObjectRef("com/tencent/mobileqq/channel/ChannelManager", nil, true)
	if r.Emu.HasNativeMethod("com/tencent/mobileqq/channel/ChannelManager", "onNativeReceive", "(Ljava/lang/String;[BZJ)V") {
		_, err := r.Emu.CallNativeInstance(
			ref,
			"com/tencent/mobileqq/channel/ChannelManager",
			"onNativeReceive",
			"(Ljava/lang/String;[BZJ)V",
			emulator.ArgString(cmd),
			emulator.ArgBytes(data),
			emulator.ArgBool(true),
			emulator.ArgLong(callbackID),
		)
		return err
	}
	_, err := r.Emu.CallNativeInstance(
		ref,
		"com/tencent/mobileqq/channel/ChannelManager",
		"onNativeReceive",
		"(Ljava/lang/String;[BZIJ)V",
		emulator.ArgString(cmd),
		emulator.ArgBytes(data),
		emulator.ArgBool(true),
		emulator.ArgInt(1000),
		emulator.ArgLong(callbackID),
	)
	return err
}

func (r *QSecRuntime) CmdWhiteList() ([]string, error) {
	if r == nil || r.Emu == nil {
		return nil, nil
	}
	ref := r.NewObjectRef("com/tencent/mobileqq/channel/ChannelManager", nil, true)
	ret, err := r.Emu.CallNativeInstance(
		ref,
		"com/tencent/mobileqq/channel/ChannelManager",
		"getCmdWhiteList",
		"()Ljava/util/ArrayList;",
	)
	if err != nil {
		return nil, err
	}
	obj := r.Emu.NativeObject(ret)
	if obj == nil {
		return nil, fmt.Errorf("ChannelManager.getCmdWhiteList returned null")
	}
	return stringListValue(obj.Value, "ChannelManager.getCmdWhiteList")
}

func (r *QSecRuntime) GetEst() ([]byte, error) {
	defer r.beginMemoryPatternStage("get-est")()
	contextRef := r.NewObjectRef("android/content/Context", nil, true)
	ref := r.NewObjectRef("com/tencent/mobileqq/qsec/qsecest/QsecEst", nil, true)
	ret, err := r.Emu.CallNativeInstance(
		ref,
		"com/tencent/mobileqq/qsec/qsecest/QsecEst",
		"d",
		"(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)[B",
		emulator.ArgRef(contextRef),
		emulator.ArgString(r.Env.GUID),
		emulator.ArgString(""),
	)
	if err != nil {
		return nil, err
	}
	data, err := r.nativeByteResult(ret, "QsecEst.d")
	if err != nil {
		return nil, err
	}
	r.storeEstData(data)
	return data, nil
}

func (r *QSecRuntime) EstInfo() (string, error) {
	return r.estInfoFromGlobal(), nil
}

func (r *QSecRuntime) estInfoFromGlobal() string {
	if r == nil || r.Global == nil {
		return "e_null"
	}
	value, ok := r.Global.Get("est_data")
	if !ok || value == nil {
		return "e_null"
	}
	switch typed := value.(type) {
	case []byte:
		if typed == nil {
			return "e_null"
		}
		return base64.StdEncoding.EncodeToString(typed)
	case *dvm.Object:
		if typed == nil || typed.Value == nil {
			return "e_null"
		}
		if data, ok := typed.Value.([]byte); ok {
			return base64.StdEncoding.EncodeToString(data)
		}
	}
	return "e_null"
}
