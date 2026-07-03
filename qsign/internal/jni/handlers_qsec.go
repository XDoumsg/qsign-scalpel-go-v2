package jni

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"github.com/sisi0318/gonidbg/dvm"

	"qsign/internal/profile"
)

func registerQSecHandlers(r *Registry) {
	r.RegisterStaticField("com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_uin:Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return stringObject(ctx, qsecConfigValue(ctx, "uin"))
	})
	r.RegisterStaticField("com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_seed:Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return stringObject(ctx, qsecConfigValue(ctx, "seed"))
	})
	r.RegisterStaticField("com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_guid:Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return stringObject(ctx, qsecConfigValue(ctx, "guid"))
	})
	r.RegisterStaticField("com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_o3did:Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return stringObject(ctx, qsecConfigValue(ctx, "o3did"))
	})
	r.RegisterStaticField("com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_q36:Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return stringObject(ctx, qsecConfigValue(ctx, "qimei36"))
	})
	r.RegisterStaticField("com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_qua:Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return stringObject(ctx, qsecConfigValue(ctx, "qua"))
	})
	r.RegisterStaticObject("com/tencent/mobileqq/dt/model/FEBound->transform(I[B)[B", func(ctx *CallContext) *dvm.Object {
		mode := ctx.Args.GetIntArg(0)
		data := []byte{}
		if arg := ctx.Args.GetObjectArg(1); arg != nil {
			if bytes, ok := arg.Value.([]byte); ok {
				data = bytes
			}
		}
		if ctx.State != nil && ctx.State.SetGlobal != nil {
			ctx.State.SetGlobal("FEBound.transform.inputHex", hex.EncodeToString(data))
			if detection := detectTransform(data, ctx.State.Version); detection != nil {
				ctx.State.SetGlobal("Detection", detection)
				ctx.State.SetGlobal("Detection.source", "FEBound.transform")
			}
		}
		out := make([]byte, len(data))
		if ctx.State != nil && ctx.State.Transform != nil {
			if transformed := ctx.State.Transform(mode, data); transformed != nil {
				out = transformed
			}
		} else {
			copy(out, data)
		}
		if ctx.State != nil && ctx.State.Trace != nil {
			ctx.State.Trace.Emit("QSecJni", "FEBound.transform", map[string]any{
				"signature": "com/tencent/mobileqq/dt/model/FEBound->transform(I[B)[B",
				"mode":      mode,
				"len":       len(data),
				"inputHex":  hex.EncodeToString(data),
				"outputHex": hex.EncodeToString(out),
			})
		}
		return &dvm.Object{Class: ctx.VM.ResolveClass("[B"), Value: out}
	})
	r.RegisterObject("com/tencent/mobileqq/qsec/qsecurity/QSec->getEstInfo()Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return stringObject(ctx, qsecEstInfo(ctx))
	})
	r.RegisterVoid("com/tencent/mobileqq/qsec/qsecurity/QSec->updateO3DID(Ljava/lang/String;)V", func(ctx *CallContext) {})
	r.RegisterVoid("com/tencent/secprotocol/ByteData->putUping(IIILjava/lang/Object;)V", func(ctx *CallContext) {})
	r.RegisterStaticObject("com/tencent/mobileqq/qsec/qsecest/QsecEst->p(Landroid/content/Context;I)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: qsecEstValue(ctx, ctx.Args.GetIntArg(1))}
	})
	r.RegisterStaticObject("com/tencent/secprotocol/t/s->c(Landroid/content/Context;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: packageName(ctx)}
	})
	r.RegisterStaticObject("com/tencent/secprotocol/t/s->d(Landroid/content/Context;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: profile.QSecSignatureMD5}
	})
	r.RegisterStaticInt("com/tencent/secprotocol/t/s->e(Landroid/content/Context;)I", func(ctx *CallContext) int32 {
		if value, ok := profile.SecProtocolAppCode(version(ctx)); ok {
			return value
		}
		if ctx.VM != nil {
			ctx.VM.ThrowException(&dvm.Object{Class: ctx.VM.ResolveClass("java/lang/IllegalStateException"), Value: "unsupported secprotocol TIM version: " + version(ctx)})
		}
		panic("unsupported JNI environment for " + ctx.Signature + ": unsupported secprotocol TIM version: " + version(ctx))
	})
}

func qsecEstInfo(ctx *CallContext) string {
	value, ok := getGlobal(ctx, "est_data")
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
		if bytes, ok := typed.Value.([]byte); ok {
			return base64.StdEncoding.EncodeToString(bytes)
		}
	}
	return "e_null"
}

func stringObject(ctx *CallContext, value string) *dvm.Object {
	return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: value}
}

func qsecConfigValue(ctx *CallContext, key string) string {
	if value, ok := getGlobal(ctx, key); ok {
		switch typed := value.(type) {
		case string:
			return typed
		case int64:
			return fmt.Sprintf("%d", typed)
		case int:
			return fmt.Sprintf("%d", typed)
		case uint64:
			return fmt.Sprintf("%d", typed)
		}
	}
	if ctx != nil && ctx.State != nil {
		switch key {
		case "uin":
			return ctx.State.UIN
		case "guid":
			return ctx.State.GUID
		case "qimei36":
			return ctx.State.Qimei36
		case "qua":
			return ctx.State.Qua
		}
	}
	return ""
}

func qsecEstValue(ctx *CallContext, id int32) string {
	if value, ok := profile.QSecEstValue(profile.QSecEstProfile{
		PackageName: packageName(ctx),
		Version:     version(ctx),
		Code:        qsecAppCode(ctx),
		EpochMS:     epochMSForQSec(ctx),
		RandomSeed:  randomSeedForQSec(ctx),
	}, id); ok {
		return value
	}
	throwUnsupported(ctx, fmt.Sprintf("不支持的QSecEstInfo ID: %d", id))
	return ""
}

func epochMSForQSec(ctx *CallContext) int64 {
	if ctx == nil || ctx.State == nil {
		return 0
	}
	return ctx.State.EpochMS
}

func randomSeedForQSec(ctx *CallContext) string {
	if ctx == nil || ctx.State == nil {
		return ""
	}
	return ctx.State.RandomSeed
}

func qsecAppCode(ctx *CallContext) string {
	if ctx != nil && ctx.State != nil && ctx.State.Code != "" {
		return ctx.State.Code
	}
	if ctx != nil && ctx.State != nil {
		if value, ok := profile.SecProtocolAppCode(ctx.State.Version); ok {
			return fmt.Sprintf("%d", value)
		}
	}
	return profile.DefaultDTCProfile().AppVersionCode
}
