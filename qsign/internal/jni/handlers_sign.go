package jni

import (
	"github.com/sisi0318/gonidbg/dvm"
	"qsign/internal/sign"
)

func registerSignHandlers(r *Registry) {
	r.RegisterNewObject("com/tencent/mobileqq/sign/QQSecuritySign$SignResult-><init>()V", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("com/tencent/mobileqq/sign/QQSecuritySign$SignResult"), Value: &sign.Result{}}
	})
	for _, field := range []string{"sign", "extra", "token"} {
		fieldName := field
		r.RegisterSetObjectField("com/tencent/mobileqq/sign/QQSecuritySign$SignResult->"+fieldName+":[B", func(ctx *CallContext) {
			result, _ := ctx.Object.Value.(*sign.Result)
			if result == nil || ctx.Value == nil {
				return
			}
			data, _ := ctx.Value.Value.([]byte)
			result.SetField(fieldName, data)
		})
	}
}
