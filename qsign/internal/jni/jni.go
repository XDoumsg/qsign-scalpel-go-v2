package jni

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/sisi0318/gonidbg/dvm"

	"qsign/internal/profile"
)

type QSecJni struct {
	dvm.AbstractJni
	registry *Registry
	state    *State
}

func NewQSecJni(registry *Registry, states ...*State) QSecJni {
	if registry == nil {
		registry = NewDefaultRegistry()
	}
	var state *State
	if len(states) > 0 {
		state = states[0]
	}
	return QSecJni{registry: registry, state: state}
}

func (j QSecJni) AcceptMethod(vm *dvm.VM, cls *dvm.Class, sig string, static bool) bool {
	if j.registry != nil && !j.registry.MethodAcceptedContext(&CallContext{VM: vm, Class: cls, Signature: sig, State: j.state}) {
		j.traceValue("AcceptMethod", sig, false)
		return false
	}
	j.traceValue("AcceptMethod", sig, true)
	if j.state != nil && j.state.Verbose {
		fmt.Fprintf(os.Stderr, "accept-method signature=%s static=%t\n", sig, static)
	}
	return j.AbstractJni.AcceptMethod(vm, cls, sig, static)
}

func (j QSecJni) CallStaticObjectMethodV(vm *dvm.VM, cls *dvm.Class, sig string, va *dvm.VaList) *dvm.Object {
	if handler, ok := j.registry.StaticObject(sig); ok {
		ctx := &CallContext{VM: vm, Class: cls, Signature: sig, Args: va, State: j.state}
		obj := handler(ctx)
		j.notifyObjectReturn(sig, obj)
		j.traceObject("CallStaticObjectMethodV", sig, obj, traceArgFields(sig, va))
		j.debugCall("CallStaticObjectMethodV", sig, cls, nil, nil, va, obj)
		return obj
	}
	j.throwUnsupported(vm, "CallStaticObjectMethodV", sig)
	j.debugCall("CallStaticObjectMethodV", sig, cls, nil, nil, va, "unsupported")
	return nil
}

func (j QSecJni) CallStaticIntMethodV(vm *dvm.VM, cls *dvm.Class, sig string, va *dvm.VaList) int32 {
	if handler, ok := j.registry.StaticInt(sig); ok {
		value := handler(&CallContext{VM: vm, Class: cls, Signature: sig, Args: va, State: j.state})
		j.traceValue("CallStaticIntMethodV", sig, value)
		j.debugCall("CallStaticIntMethodV", sig, cls, nil, nil, va, value)
		return value
	}
	j.throwUnsupported(vm, "CallStaticIntMethodV", sig)
	j.debugCall("CallStaticIntMethodV", sig, cls, nil, nil, va, "unsupported")
	return 0
}

func (j QSecJni) CallStaticBooleanMethodV(vm *dvm.VM, cls *dvm.Class, sig string, va *dvm.VaList) bool {
	if handler, ok := j.registry.StaticBoolean(sig); ok {
		value := handler(&CallContext{VM: vm, Class: cls, Signature: sig, Args: va, State: j.state})
		j.traceValue("CallStaticBooleanMethodV", sig, value)
		j.debugCall("CallStaticBooleanMethodV", sig, cls, nil, nil, va, value)
		return value
	}
	j.throwUnsupported(vm, "CallStaticBooleanMethodV", sig)
	j.debugCall("CallStaticBooleanMethodV", sig, cls, nil, nil, va, "unsupported")
	return false
}

func (j QSecJni) CallStaticVoidMethodV(vm *dvm.VM, cls *dvm.Class, sig string, va *dvm.VaList) {
	if handler, ok := j.registry.StaticVoid(sig); ok {
		handler(&CallContext{VM: vm, Class: cls, Signature: sig, Args: va, State: j.state})
		j.traceValue("CallStaticVoidMethodV", sig, "")
		j.debugCall("CallStaticVoidMethodV", sig, cls, nil, nil, va, "void")
		return
	}
	j.throwUnsupported(vm, "CallStaticVoidMethodV", sig)
	j.debugCall("CallStaticVoidMethodV", sig, cls, nil, nil, va, "unsupported")
}

func (j QSecJni) CallObjectMethodV(vm *dvm.VM, obj *dvm.Object, sig string, va *dvm.VaList) *dvm.Object {
	if handler, ok := j.registry.Object(sig); ok {
		ctx := &CallContext{VM: vm, Object: obj, Signature: sig, Args: va, State: j.state}
		out := handler(ctx)
		j.notifyObjectReturn(sig, out)
		j.traceObject("CallObjectMethodV", sig, out)
		j.debugCall("CallObjectMethodV", sig, nil, obj, nil, va, out)
		return out
	}
	j.throwUnsupported(vm, "CallObjectMethodV", sig)
	j.debugCall("CallObjectMethodV", sig, nil, obj, nil, va, "unsupported")
	return nil
}

func (j QSecJni) CallBooleanMethodV(vm *dvm.VM, obj *dvm.Object, sig string, va *dvm.VaList) bool {
	if sig == "java/io/File->canRead()Z" {
		path, _ := obj.Value.(string)
		if profile.FileReadBlocked(packageName(&CallContext{State: j.state}), path) {
			j.traceValue("CallBooleanMethodV", sig, false)
			j.debugCall("CallBooleanMethodV", sig, nil, obj, nil, va, false)
			return false
		}
	}
	if handler, ok := j.registry.Boolean(sig); ok {
		value := handler(&CallContext{VM: vm, Object: obj, Signature: sig, Args: va, State: j.state})
		j.traceValue("CallBooleanMethodV", sig, value)
		j.debugCall("CallBooleanMethodV", sig, nil, obj, nil, va, value)
		return value
	}
	j.throwUnsupported(vm, "CallBooleanMethodV", sig)
	j.debugCall("CallBooleanMethodV", sig, nil, obj, nil, va, "unsupported")
	return false
}

func (j QSecJni) CallVoidMethodV(vm *dvm.VM, obj *dvm.Object, sig string, va *dvm.VaList) {
	if handler, ok := j.registry.Void(sig); ok {
		handler(&CallContext{VM: vm, Object: obj, Signature: sig, Args: va, State: j.state})
		j.traceValue("CallVoidMethodV", sig, "")
		j.debugCall("CallVoidMethodV", sig, nil, obj, nil, va, "void")
		return
	}
	j.throwUnsupported(vm, "CallVoidMethodV", sig)
	j.debugCall("CallVoidMethodV", sig, nil, obj, nil, va, "unsupported")
}

func (j QSecJni) CallIntMethodV(vm *dvm.VM, obj *dvm.Object, sig string, va *dvm.VaList) int32 {
	if handler, ok := j.registry.Int(sig); ok {
		value := handler(&CallContext{VM: vm, Object: obj, Signature: sig, Args: va, State: j.state})
		j.traceValue("CallIntMethodV", sig, value)
		j.debugCall("CallIntMethodV", sig, nil, obj, nil, va, value)
		return value
	}
	j.throwUnsupported(vm, "CallIntMethodV", sig)
	j.debugCall("CallIntMethodV", sig, nil, obj, nil, va, "unsupported")
	return 0
}

func (j QSecJni) NewObjectV(vm *dvm.VM, cls *dvm.Class, sig string, va *dvm.VaList) *dvm.Object {
	if handler, ok := j.registry.NewObject(sig); ok {
		obj := handler(&CallContext{VM: vm, Class: cls, Signature: sig, Args: va, State: j.state})
		j.notifyObjectReturn(sig, obj)
		j.traceObject("NewObjectV", sig, obj)
		j.debugCall("NewObjectV", sig, cls, nil, nil, va, obj)
		return obj
	}
	j.throwUnsupported(vm, "NewObjectV", sig)
	j.debugCall("NewObjectV", sig, cls, nil, nil, va, "unsupported")
	return nil
}

func (j QSecJni) GetStaticObjectField(vm *dvm.VM, cls *dvm.Class, sig string) *dvm.Object {
	if handler, ok := j.registry.StaticField(sig); ok {
		obj := handler(&CallContext{VM: vm, Class: cls, Signature: sig, State: j.state})
		j.notifyObjectReturn(sig, obj)
		j.traceObject("GetStaticObjectField", sig, obj)
		j.debugCall("GetStaticObjectField", sig, cls, nil, nil, nil, obj)
		return obj
	}
	j.throwUnsupported(vm, "GetStaticObjectField", sig)
	j.debugCall("GetStaticObjectField", sig, cls, nil, nil, nil, "unsupported")
	return nil
}

func (j QSecJni) GetStaticIntField(vm *dvm.VM, cls *dvm.Class, sig string) int32 {
	if handler, ok := j.registry.StaticIntField(sig); ok {
		value := handler(&CallContext{VM: vm, Class: cls, Signature: sig, State: j.state})
		j.traceValue("GetStaticIntField", sig, value)
		j.debugCall("GetStaticIntField", sig, cls, nil, nil, nil, value)
		return value
	}
	j.throwUnsupported(vm, "GetStaticIntField", sig)
	j.debugCall("GetStaticIntField", sig, cls, nil, nil, nil, "unsupported")
	return 0
}

func (j QSecJni) GetObjectField(vm *dvm.VM, obj *dvm.Object, sig string) *dvm.Object {
	if handler, ok := j.registry.ObjectField(sig); ok {
		out := handler(&CallContext{VM: vm, Object: obj, Signature: sig, State: j.state})
		j.notifyObjectReturn(sig, out)
		j.traceObject("GetObjectField", sig, out)
		j.debugCall("GetObjectField", sig, nil, obj, nil, nil, out)
		return out
	}
	j.throwUnsupported(vm, "GetObjectField", sig)
	j.debugCall("GetObjectField", sig, nil, obj, nil, nil, "unsupported")
	return nil
}

func (j QSecJni) notifyObjectReturn(sig string, obj *dvm.Object) {
	if j.state != nil && j.state.OnObjectReturn != nil {
		j.state.OnObjectReturn(sig, obj)
	}
}

func (j QSecJni) GetIntField(vm *dvm.VM, obj *dvm.Object, sig string) int32 {
	if handler, ok := j.registry.IntField(sig); ok {
		value := handler(&CallContext{VM: vm, Object: obj, Signature: sig, State: j.state})
		j.traceValue("GetIntField", sig, value)
		j.debugCall("GetIntField", sig, nil, obj, nil, nil, value)
		return value
	}
	j.throwUnsupported(vm, "GetIntField", sig)
	j.debugCall("GetIntField", sig, nil, obj, nil, nil, "unsupported")
	return 0
}

func (j QSecJni) traceObject(event string, sig string, obj *dvm.Object, extras ...map[string]any) {
	if j.state == nil || j.state.Trace == nil {
		return
	}
	fields := map[string]any{"signature": sig, "null": obj == nil}
	for _, extra := range extras {
		for key, value := range extra {
			fields[key] = value
		}
	}
	if obj != nil {
		if obj.Class != nil {
			fields["className"] = obj.Class.Name
		}
		fields["value"] = traceValueString(obj.Value)
	}
	j.state.Trace.Emit("QSecJni", event, fields)
}

func traceArgFields(sig string, va *dvm.VaList) map[string]any {
	if va == nil {
		return nil
	}
	switch sig {
	case "com/tencent/mobileqq/dt/app/Dtc->mmKVValue(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->mmQsecKVValue(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->mmQsecKVValueBytes(Ljava/lang/String;)[B",
		"com/tencent/mobileqq/dt/app/Dtc->getPropSafe(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getStorage(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->systemGetSafe(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getIME(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getUid(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getApkPath(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getAppInstallTime(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getAppVersionName(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getAppVersionCode(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getDensity(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getFontDpi(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getScreenSize(Ljava/lang/String;)Ljava/lang/String;":
		return map[string]any{"key": va.GetStringArg(0)}
	default:
		return nil
	}
}

func (j QSecJni) traceValue(event string, sig string, value any) {
	if j.state == nil || j.state.Trace == nil {
		return
	}
	j.state.Trace.Emit("QSecJni", event, map[string]any{
		"signature": sig,
		"value":     traceValueString(value),
	})
}

func traceValueString(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case []byte:
		return fmt.Sprintf("%x", typed)
	case string:
		return typed
	default:
		return fmt.Sprintf("%v", typed)
	}
}

func (j QSecJni) debugCall(event string, sig string, cls *dvm.Class, receiver *dvm.Object, value *dvm.Object, va *dvm.VaList, ret any) {
	if j.state == nil || !j.state.Verbose {
		return
	}
	fields := []string{
		"event=" + event,
		"signature=" + sig,
	}
	if cls != nil {
		fields = append(fields, "class="+cls.Name)
	}
	if receiver != nil {
		fields = append(fields, "receiver="+debugObjectString(receiver))
	}
	if value != nil {
		fields = append(fields, "value="+debugObjectString(value))
	}
	if va != nil {
		fields = append(fields, "args="+debugVaArgs(sig, va))
	}
	fields = append(fields, "ret="+debugReturnString(ret))
	fmt.Fprintf(os.Stderr, "jni-io %s\n", strings.Join(fields, " "))
}

func debugVaArgs(sig string, va *dvm.VaList) string {
	descs := methodParamDescriptors(sig)
	if len(descs) == 0 {
		return "[]"
	}
	parts := make([]string, 0, len(descs))
	for i, desc := range descs {
		raw := va.RawArg(i)
		parts = append(parts, fmt.Sprintf("%d:%s@0x%x=%s", i, desc, raw, debugArgValue(desc, va, i)))
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func debugArgValue(desc string, va *dvm.VaList, idx int) string {
	if isObjectDescriptor(desc) {
		return debugObjectString(va.GetObjectArg(idx))
	}
	switch desc {
	case "Z":
		return strconv.FormatBool(va.GetIntArg(idx) != 0)
	case "B", "S", "I":
		return fmt.Sprintf("%d", va.GetIntArg(idx))
	case "C":
		return strconv.QuoteRune(rune(uint16(va.GetIntArg(idx))))
	case "J":
		return fmt.Sprintf("%d", va.GetLongArg(idx))
	case "F", "D":
		return fmt.Sprintf("raw=0x%x", va.RawArg(idx))
	default:
		return fmt.Sprintf("raw=0x%x", va.RawArg(idx))
	}
}

func methodParamDescriptors(sig string) []string {
	start := strings.Index(sig, "(")
	if start < 0 {
		return nil
	}
	end := strings.Index(sig[start:], ")")
	if end < 0 {
		return nil
	}
	params := sig[start+1 : start+end]
	out := []string{}
	for i := 0; i < len(params); {
		begin := i
		for i < len(params) && params[i] == '[' {
			i++
		}
		if i >= len(params) {
			out = append(out, params[begin:])
			break
		}
		if params[i] == 'L' {
			semi := strings.IndexByte(params[i:], ';')
			if semi < 0 {
				out = append(out, params[begin:])
				break
			}
			i += semi + 1
			out = append(out, params[begin:i])
			continue
		}
		i++
		out = append(out, params[begin:i])
	}
	return out
}

func isObjectDescriptor(desc string) bool {
	return strings.HasPrefix(desc, "L") || strings.HasPrefix(desc, "[")
}

func debugReturnString(value any) string {
	switch typed := value.(type) {
	case nil:
		return "null"
	case *dvm.Object:
		return debugObjectString(typed)
	case bool:
		return strconv.FormatBool(typed)
	case int32:
		return fmt.Sprintf("%d", typed)
	case int64:
		return fmt.Sprintf("%d", typed)
	case string:
		if typed == "void" || typed == "unsupported" {
			return typed
		}
		return strconv.Quote(typed)
	default:
		return fmt.Sprintf("%v", typed)
	}
}

func debugObjectString(obj *dvm.Object) string {
	if obj == nil {
		return "null"
	}
	className := "<nil-class>"
	if obj.Class != nil {
		className = obj.Class.Name
	}
	return className + "(" + debugRawValueString(obj.Value) + ")"
}

func debugRawValueString(value any) string {
	switch typed := value.(type) {
	case nil:
		return "nil"
	case string:
		return strconv.Quote(typed)
	case []byte:
		return fmt.Sprintf("len=%d hex=%x", len(typed), typed)
	case []dvm.Ref:
		refs := make([]string, 0, len(typed))
		for _, ref := range typed {
			refs = append(refs, fmt.Sprintf("0x%x", int32(ref)))
		}
		return fmt.Sprintf("len=%d refs=[%s]", len(typed), strings.Join(refs, ","))
	case []*dvm.Object:
		items := make([]string, 0, len(typed))
		for _, obj := range typed {
			items = append(items, debugObjectString(obj))
		}
		return fmt.Sprintf("len=%d objects=[%s]", len(typed), strings.Join(items, ","))
	case map[string]string:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, key := range keys {
			parts = append(parts, strconv.Quote(key)+":"+strconv.Quote(typed[key]))
		}
		return "{" + strings.Join(parts, ",") + "}"
	default:
		return fmt.Sprintf("%v", typed)
	}
}

func (j QSecJni) throwUnsupported(vm *dvm.VM, event string, sig string) {
	if vm != nil {
		vm.ThrowException(&dvm.Object{
			Class: vm.ResolveClass("java/lang/UnsupportedOperationException"),
			Value: "unsupported JNI signature: " + sig,
		})
	}
	j.traceValue(event, sig, "unsupported")
	if j.state != nil && j.state.Verbose {
		fmt.Fprintf(os.Stderr, "unsupported-jni event=%s signature=%s\n", event, sig)
	}
	panic(UnsupportedSignatureError{Signature: sig})
}

func (j QSecJni) SetObjectField(vm *dvm.VM, obj *dvm.Object, sig string, val *dvm.Object) {
	if handler, ok := j.registry.SetObjectField(sig); ok {
		handler(&CallContext{VM: vm, Object: obj, Signature: sig, Value: val, State: j.state})
		j.debugCall("SetObjectField", sig, nil, obj, val, nil, "void")
		return
	}
	j.throwUnsupported(vm, "SetObjectField", sig)
	j.debugCall("SetObjectField", sig, nil, obj, val, nil, "unsupported")
}
