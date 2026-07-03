package jni

import (
	"fmt"

	"github.com/sisi0318/gonidbg/dvm"

	"qsign/internal/profile"
)

func NewDefaultRegistry() *Registry {
	r := NewRegistry()
	RegisterDefaultHandlers(r)
	return r
}

func RegisterDefaultHandlers(r *Registry) {
	r.RejectMethod("com/tencent/mobileqq/dt/app/Dtc->systemGetsafe(Ljava/lang/String;)Ljava/lang/String")
	r.RejectMethod("com/tencent/mobileqq/dt/app/Dtc->systemGetsafe(Ljava/lang/String;)Ljava/lang/String;")
	r.RegisterAcceptMethod("com/tencent/mobileqq/qsec/qsecest/QsecEst->p(Landroid/content/Context;I)Ljava/lang/String;", func(ctx *CallContext) bool {
		return packageName(ctx) != profile.DefaultPackageName
	})
	r.RegisterAcceptMethod("com/tencent/qqprotect/qsec/QSecFramework->goingUp(JJJJLjava/lang/Object;Ljava/lang/Object;[Ljava/lang/Object;[Ljava/lang/Object;)I", func(ctx *CallContext) bool {
		return packageName(ctx) != profile.DefaultPackageName
	})

	registerJavaHandlers(r)
	registerAndroidHandlers(r)
	registerSignHandlers(r)
	registerQSecHandlers(r)
	registerDtcHandlers(r)
	registerChannelHandlers(r)
}

func packageName(ctx *CallContext) string {
	if ctx != nil && ctx.State != nil && ctx.State.Package != "" {
		return ctx.State.Package
	}
	return profile.DefaultPackageName
}

func version(ctx *CallContext) string {
	if ctx != nil && ctx.State != nil && ctx.State.Version != "" {
		return ctx.State.Version
	}
	return profile.DefaultQSignVersion
}

func apkPath(ctx *CallContext) string {
	return profile.APKPath(packageName(ctx))
}

func setGlobal(ctx *CallContext, key string, value any) {
	if ctx != nil && ctx.State != nil && ctx.State.SetGlobal != nil {
		ctx.State.SetGlobal(key, value)
	}
}

func getGlobal(ctx *CallContext, key string) (any, bool) {
	if ctx != nil && ctx.State != nil && ctx.State.GetGlobal != nil {
		return ctx.State.GetGlobal(key)
	}
	return nil, false
}

func stringMapGlobal(ctx *CallContext, key string) map[string]string {
	value, _ := getGlobal(ctx, key)
	if typed, ok := value.(map[string]string); ok && typed != nil {
		return typed
	}
	return map[string]string{}
}

func bytesMapGlobal(ctx *CallContext, key string) map[string][]byte {
	value, _ := getGlobal(ctx, key)
	if typed, ok := value.(map[string][]byte); ok && typed != nil {
		return typed
	}
	return map[string][]byte{}
}

func throwUnsupported(ctx *CallContext, message string) {
	if ctx != nil && ctx.VM != nil {
		ctx.VM.ThrowException(&dvm.Object{Class: ctx.VM.ResolveClass("java/lang/UnsupportedOperationException"), Value: message})
	}
	if ctx != nil && ctx.Signature != "" {
		panic(fmt.Sprintf("unsupported JNI environment for %s: %s", ctx.Signature, message))
	}
	panic("unsupported JNI environment: " + message)
}
