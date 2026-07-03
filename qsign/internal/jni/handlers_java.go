package jni

import (
	"encoding/binary"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/sisi0318/gonidbg/dvm"
)

type stackTraceElement struct {
	ClassName  string
	MethodName string
	FileName   string
	Line       int
}

func registerJavaHandlers(r *Registry) {
	r.RegisterNewObject("java/lang/String-><init>([BLjava/lang/String;)V", func(ctx *CallContext) *dvm.Object {
		data := []byte{}
		if arg := ctx.Args.GetObjectArg(0); arg != nil {
			if bytes, ok := arg.Value.([]byte); ok {
				data = bytes
			}
		}
		value, ok := javaStringFromBytes(data, ctx.Args.GetStringArg(1))
		if !ok && ctx.VM != nil {
			ctx.VM.ThrowException(&dvm.Object{Class: ctx.VM.ResolveClass("java/io/UnsupportedEncodingException"), Value: ctx.Args.GetStringArg(1)})
		}
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: value}
	})
	r.RegisterNewObject("java/util/ArrayList-><init>()V", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/util/ArrayList"), Value: []any{}}
	})
	r.RegisterInt("java/lang/String->hashCode()I", func(ctx *CallContext) int32 {
		if ctx.Object == nil {
			return 0
		}
		if s, ok := ctx.Object.Value.(string); ok {
			return javaStringHashCode(s)
		}
		return 0
	})
	r.RegisterStaticObject("java/lang/Thread->currentThread()Ljava/lang/Thread;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/Thread"), Value: nil}
	})
	r.RegisterStaticObject("java/lang/ClassLoader->getSystemClassLoader()Ljava/lang/ClassLoader;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/ClassLoader"), Value: "system"}
	})
	r.RegisterObject("java/lang/ClassLoader->loadClass(Ljava/lang/String;)Ljava/lang/Class;", func(ctx *CallContext) *dvm.Object {
		name := ctx.Args.GetStringArg(0)
		if name == "" || classLoaderShouldMiss(name) {
			if ctx.VM != nil {
				ctx.VM.ThrowException(&dvm.Object{Class: ctx.VM.ResolveClass("java/lang/ClassNotFoundException"), Value: name})
			}
			return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/Class"), Value: nil}
		}
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/Class"), Value: name}
	})
	r.RegisterObject("java/lang/Thread->getStackTrace()[Ljava/lang/StackTraceElement;", func(ctx *CallContext) *dvm.Object {
		refs := stackTraceRefs(ctx)
		return &dvm.Object{Class: ctx.VM.ResolveClass("[Ljava/lang/StackTraceElement;"), Value: refs}
	})
	r.RegisterObject("java/lang/StackTraceElement->getMethodName()Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		el, _ := ctx.Object.Value.(stackTraceElement)
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: el.MethodName}
	})
	r.RegisterObject("java/lang/StackTraceElement->getClassName()Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		el, _ := ctx.Object.Value.(stackTraceElement)
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: el.ClassName}
	})
	r.RegisterObject("java/lang/VMClassLoader->findLoadedClass(Ljava/lang/ClassLoader;Ljava/lang/String;)Ljava/lang/Class;", func(ctx *CallContext) *dvm.Object {
		return nil
	})
	r.RegisterBoolean("java/util/ArrayList->add(Ljava/lang/Object;)Z", func(ctx *CallContext) bool {
		if ctx.Object == nil {
			return false
		}
		list, _ := ctx.Object.Value.([]any)
		var value any
		if obj := ctx.Args.GetObjectArg(0); obj != nil {
			value = obj.Value
		}
		list = append(list, value)
		ctx.Object.Value = list
		return true
	})
}

func classLoaderShouldMiss(name string) bool {
	switch strings.ReplaceAll(name, ".", "/") {
	case "com/tencent/mobileqq/dt/Dc",
		"com/tencent/mobileqq/dt/Dte",
		"com/tencent/mobileqq/dt/app/Cbaz":
		return true
	default:
		return false
	}
}

func javaStringFromBytes(data []byte, charset string) (string, bool) {
	name := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(charset), "_", "-"))
	switch name {
	case "", "UTF-8", "UTF8":
		if !utf8.Valid(data) {
			return string([]rune(string(data))), true
		}
		return string(data), true
	case "US-ASCII", "ASCII":
		runes := make([]rune, len(data))
		for i, b := range data {
			if b <= 0x7f {
				runes[i] = rune(b)
			} else {
				runes[i] = utf8.RuneError
			}
		}
		return string(runes), true
	case "ISO-8859-1", "ISO8859-1", "LATIN1", "LATIN-1":
		runes := make([]rune, len(data))
		for i, b := range data {
			runes[i] = rune(b)
		}
		return string(runes), true
	case "UTF-16":
		if len(data) >= 2 {
			switch {
			case data[0] == 0xfe && data[1] == 0xff:
				return utf16BytesToString(data[2:], binary.BigEndian), true
			case data[0] == 0xff && data[1] == 0xfe:
				return utf16BytesToString(data[2:], binary.LittleEndian), true
			}
		}
		return utf16BytesToString(data, binary.BigEndian), true
	case "UTF-16BE":
		return utf16BytesToString(data, binary.BigEndian), true
	case "UTF-16LE":
		return utf16BytesToString(data, binary.LittleEndian), true
	default:
		return "", false
	}
}

func utf16BytesToString(data []byte, order binary.ByteOrder) string {
	units := make([]uint16, 0, len(data)/2)
	for len(data) >= 2 {
		units = append(units, order.Uint16(data[:2]))
		data = data[2:]
	}
	return string(utf16.Decode(units))
}

func stackTraceRefs(ctx *CallContext) []dvm.Ref {
	elements, ok := stackTraceForCall(ctx)
	if !ok {
		if ctx != nil && ctx.VM != nil {
			ctx.VM.ThrowException(&dvm.Object{Class: ctx.VM.ResolveClass("java/lang/UnsupportedOperationException"), Value: "unsupported stack trace call"})
		}
		if ctx != nil && ctx.Signature != "" {
			panic("unsupported JNI environment for " + ctx.Signature + ": unsupported stack trace call")
		}
		panic("unsupported JNI environment: unsupported stack trace call")
	}
	refs := make([]dvm.Ref, len(elements))
	cls := ctx.VM.ResolveClass("java/lang/StackTraceElement")
	for i, el := range elements {
		refs[i] = ctx.VM.NewObject(cls, el)
	}
	return refs
}

func stackTraceForCall(ctx *CallContext) ([]stackTraceElement, bool) {
	call := ""
	if ctx.State != nil && ctx.State.Call != nil {
		call = ctx.State.Call()
	}
	switch call {
	case "energy":
		return []stackTraceElement{
			{"dalvik.system.VMStack", "getThreadStackTrace", "", -2},
			{"java.lang.Thread", "getStackTrace", "", 1720},
			{"com.tencent.mobileqq.qsec.qsecdandelionsdk.Dandelion", "energy", "", -2},
			{"com.tencent.mobileqq.qsec.qsecdandelionsdk.Dandelion", "fly", "", 6},
			{"com.tencent.mobileqq.qsec.qsecurity.QSec", "getLiteSign", "", 1},
			{"oicq.wlogin_sdk.tlv_type.tlv_t544", "get_tlv_544", "", 17},
			{"oicq.wlogin_sdk.request.j", "a", "", 301},
			{"oicq.wlogin_sdk.request.j", "a", "", 6},
			{"oicq.wlogin_sdk.request.WtloginHelper", "GetStWithPasswd", "", 8},
			{"oicq.wlogin_sdk.request.WtloginHelper", "access$500", "", 0},
			{"oicq.wlogin_sdk.request.WtloginHelper$HelperThread", "run", "", 83},
		}, true
	case "initUin":
		return []stackTraceElement{
			{"dalvik.system.VMStack", "getThreadStackTrace", "", -2},
			{"java.lang.Thread", "getStackTrace", "", 1720},
			{"com.tencent.mobileqq.dt.Dtn", "initUin", "", -2},
			{"com.tencent.mobileqq.fe.FEKit", "initContext", "", 6},
			{"com.tencent.mobileqq.fe.FEKit", "init", "", 7},
			{"com.tencent.mobileqq.msf.core.d0.a", "a", "", 35},
		}, true
	case "sign":
		return []stackTraceElement{
			{"dalvik.system.VMStack", "getThreadStackTrace", "", -2},
			{"java.lang.Thread", "getStackTrace", "", 1720},
			{"com.tencent.mobileqq.sign.QQSecuritySign", "getSign", "", -2},
			{"com.tencent.mobileqq.sign.QQSecuritySign", "getSign", "", 6},
			{"com.tencent.mobileqq.fe.FEKit", "getSign", "", 7},
			{signMSFCoreClass(ctx), "a", "", 35},
			{"com.tencent.mobileqq.msf.core.r", "a", "", 298},
			{"com.tencent.mobileqq.msf.core.r", "b", "", 251},
			{"com.tencent.mobileqq.msf.core.r", "d", "", 17},
			{"com.tencent.mobileqq.msf.core.r", "a", "", 6},
			{"com.tencent.mobileqq.msf.core.r$d", "run", "", 41},
		}, true
	default:
		return nil, false
	}
}

func signMSFCoreClass(ctx *CallContext) string {
	if versionGreaterThan(ctxVersion(ctx), "9.0.65") {
		return "com.tencent.mobileqq.msf.core.d0.a"
	}
	return "com.tencent.mobileqq.msf.core.a0.a"
}

func ctxVersion(ctx *CallContext) string {
	if ctx != nil && ctx.State != nil {
		return ctx.State.Version
	}
	return ""
}

func versionGreaterThan(left, right string) bool {
	leftParts := parseVersionParts(left)
	rightParts := parseVersionParts(right)
	n := len(leftParts)
	if len(rightParts) > n {
		n = len(rightParts)
	}
	for i := 0; i < n; i++ {
		var l, r int
		if i < len(leftParts) {
			l = leftParts[i]
		}
		if i < len(rightParts) {
			r = rightParts[i]
		}
		if l != r {
			return l > r
		}
	}
	return false
}

func parseVersionParts(value string) []int {
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ".")
	out := make([]int, len(parts))
	for i, part := range parts {
		n, _ := strconv.Atoi(part)
		out[i] = n
	}
	return out
}

func javaStringHashCode(s string) int32 {
	var h int32
	for _, unit := range utf16.Encode([]rune(s)) {
		h = 31*h + int32(unit)
	}
	return h
}
