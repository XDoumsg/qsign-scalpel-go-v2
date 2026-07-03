package jni

import (
	"github.com/sisi0318/gonidbg/dvm"
	"qsign/internal/profile"
	"strconv"
	"testing"
)

func TestQsecEstValueMigratedFromKotlin(t *testing.T) {
	vm := dvm.NewVM()
	ctx := &CallContext{VM: vm, State: &State{Package: "com.tencent.tim", Version: "3.5.2", Code: "345971138", EpochMS: 1673390476123, RandomSeed: "seed-a"}}
	cases := map[int32]string{
		0:   "26",
		1:   "k1",
		23:  "8",
		26:  profile.QSecSignatureMD5,
		28:  "com.tencent.tim",
		43:  "com.tencent.tim",
		51:  "3.5.2",
		52:  "345971138",
		72:  "800,1217",
		77:  "34359738368",
		89:  "1673390476123",
		90:  "0",
		105: "0",
	}
	for id, want := range cases {
		if got := qsecEstValue(ctx, id); got != want {
			t.Fatalf("id %d = %q, want %q", id, got, want)
		}
	}
	assertPanics(t, func() { qsecEstValue(ctx, 106) })
	if !vm.ExceptionCheck() {
		t.Fatal("unsupported QSecEst ID should set pending exception like Kotlin error(...)")
	}
	vm.ExceptionClear()
	got75 := qsecEstValue(ctx, 75)
	value75, err := strconv.Atoi(got75)
	if err != nil || value75 < 0 || value75 > 500000 {
		t.Fatalf("seeded id 75 = %q err=%v", got75, err)
	}
	got86 := qsecEstValue(ctx, 86)
	if len(got86) != 32 || !isAlphaNum(got86) {
		t.Fatalf("seeded id 86 = %q", got86)
	}
	ctx.State.EpochMS = 0
	if got := qsecEstValue(ctx, 89); got != "1673390476000" {
		t.Fatalf("epoch fallback id 89 = %q", got)
	}
	ctx.State.RandomSeed = ""
	if got := qsecEstValue(ctx, 75); got != "114514" {
		t.Fatalf("random fallback id 75 = %q", got)
	}
	if got := qsecEstValue(ctx, 86); got != "abcdefghijklmnopqrstuvwxyzABCDEF" {
		t.Fatalf("random fallback id 86 = %q", got)
	}
}

func isAlphaNum(value string) bool {
	for _, ch := range value {
		if ch >= '0' && ch <= '9' {
			continue
		}
		if ch >= 'A' && ch <= 'Z' {
			continue
		}
		if ch >= 'a' && ch <= 'z' {
			continue
		}
		return false
	}
	return true
}

func TestJavaStringByteConstructorDecodesCharset(t *testing.T) {
	cases := []struct {
		name    string
		data    []byte
		charset string
		want    string
		ok      bool
	}{
		{name: "utf8", data: []byte("hello"), charset: "UTF-8", want: "hello", ok: true},
		{name: "ascii", data: []byte{'A', 0xff}, charset: "US-ASCII", want: "A\uFFFD", ok: true},
		{name: "latin1", data: []byte{0x63, 0x61, 0x66, 0xe9}, charset: "ISO-8859-1", want: "café", ok: true},
		{name: "utf16be", data: []byte{0x00, 0x68, 0x00, 0x69}, charset: "UTF-16BE", want: "hi", ok: true},
		{name: "utf16le-bom", data: []byte{0xff, 0xfe, 0x68, 0x00, 0x69, 0x00}, charset: "UTF-16", want: "hi", ok: true},
		{name: "unsupported", data: []byte("hello"), charset: "GBK", want: "", ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := javaStringFromBytes(tc.data, tc.charset)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("javaStringFromBytes(%q) = %q ok=%v, want %q ok=%v", tc.charset, got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestJavaStringHashCodeUsesUTF16Units(t *testing.T) {
	cases := map[string]int32{
		"":             0,
		"abc":          96354,
		"\U0001f600":   1772899,
		"a\U0001f600b": 57849694,
	}
	for input, want := range cases {
		if got := javaStringHashCode(input); got != want {
			t.Fatalf("javaStringHashCode(%q) = %d, want %d", input, got, want)
		}
	}
}

func TestJavaStringByteConstructorSetsExceptionForUnsupportedCharset(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	handler, ok := registry.NewObject("java/lang/String-><init>([BLjava/lang/String;)V")
	if !ok {
		t.Fatal("missing String byte constructor")
	}
	data := vm.NewObject(vm.ResolveClass("[B"), []byte("hello"))
	charset := vm.NewObject(vm.ResolveClass("java/lang/String"), "GBK")
	ctx := &CallContext{VM: vm, Args: dvm.NewVaList(vm, []uint64{uint64(data), uint64(charset)})}
	if got := handler(ctx).Value; got != "" {
		t.Fatalf("unsupported charset string = %#v", got)
	}
	if !vm.ExceptionCheck() {
		t.Fatal("unsupported charset should set a pending exception")
	}
	vm.ExceptionClear()

	charset = vm.NewObject(vm.ResolveClass("java/lang/String"), "ISO-8859-1")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(data), uint64(charset)})
	if got := handler(ctx).Value; got != "hello" {
		t.Fatalf("latin1 constructor = %#v", got)
	}
	if vm.ExceptionCheck() {
		t.Fatal("supported charset should not set a pending exception")
	}
}

func TestSecProtocolHandlersUseProfileValues(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	ctx := &CallContext{
		VM:    vm,
		State: &State{Package: "com.tencent.tim", Version: "3.5.2"},
	}
	signature, ok := registry.StaticObject("com/tencent/secprotocol/t/s->d(Landroid/content/Context;)Ljava/lang/String;")
	if !ok {
		t.Fatal("missing secprotocol signature handler")
	}
	if got := signature(ctx).Value; got != profile.QSecSignatureMD5 {
		t.Fatalf("signature = %#v", got)
	}
	code, ok := registry.StaticInt("com/tencent/secprotocol/t/s->e(Landroid/content/Context;)I")
	if !ok {
		t.Fatal("missing secprotocol code handler")
	}
	if got := code(ctx); got != 345971138 {
		t.Fatalf("3.5.2 code = %d", got)
	}
	if vm.ExceptionCheck() {
		t.Fatal("supported secprotocol version should not set a pending exception")
	}
	ctx.State.Version = "3.5.1"
	if got := code(ctx); got != 345546704 {
		t.Fatalf("3.5.1 code = %d", got)
	}
	ctx.State.Version = "9.1.16"
	assertPanics(t, func() { code(ctx) })
	if !vm.ExceptionCheck() {
		t.Fatal("unsupported secprotocol version should set a pending exception")
	}
	vm.ExceptionClear()
}

func TestQSecConfigStaticFieldsUseStateAndGlobals(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	globals := map[string]any{
		"uin":     int64(10086),
		"seed":    "seed-a",
		"o3did":   "o3-a",
		"qimei36": "q36-from-global",
	}
	ctx := &CallContext{
		VM: vm,
		State: &State{
			UIN:     "10000",
			GUID:    "guid-a",
			Qimei36: "q36-a",
			Qua:     "qua-a",
			GetGlobal: func(key string) (any, bool) {
				value, ok := globals[key]
				return value, ok
			},
		},
	}
	cases := map[string]string{
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_uin:Ljava/lang/String;":   "10086",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_seed:Ljava/lang/String;":  "seed-a",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_guid:Ljava/lang/String;":  "guid-a",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_o3did:Ljava/lang/String;": "o3-a",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_q36:Ljava/lang/String;":   "q36-from-global",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_qua:Ljava/lang/String;":   "qua-a",
	}
	for sig, want := range cases {
		handler, ok := registry.StaticField(sig)
		if !ok {
			t.Fatalf("missing static field handler %s", sig)
		}
		if got := handler(ctx).Value; got != want {
			t.Fatalf("%s = %#v, want %q", sig, got, want)
		}
	}
}

func TestQSecGetEstInfoUsesGlobalBytes(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	globals := map[string]any{}
	ctx := &CallContext{
		VM: vm,
		State: &State{
			GetGlobal: func(key string) (any, bool) {
				value, ok := globals[key]
				return value, ok
			},
		},
	}
	handler, ok := registry.Object("com/tencent/mobileqq/qsec/qsecurity/QSec->getEstInfo()Ljava/lang/String;")
	if !ok {
		t.Fatal("missing QSec.getEstInfo handler")
	}
	if got := handler(ctx).Value; got != "e_null" {
		t.Fatalf("empty est info = %#v", got)
	}

	globals["est_data"] = []byte{0x01, 0x02, 0x03, 0x04}
	if got := handler(ctx).Value; got != "AQIDBA==" {
		t.Fatalf("byte est info = %#v", got)
	}

	globals["est_data"] = &dvm.Object{Class: vm.ResolveClass("[B"), Value: []byte{0xff, 0x00}}
	if got := handler(ctx).Value; got != "/wA=" {
		t.Fatalf("object est info = %#v", got)
	}
}

func TestChannelProxySendMessageMatchesKotlinPacketBranch(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	var packets []struct {
		cmd        string
		dataHex    string
		callbackID int64
	}
	ctx := &CallContext{
		VM: vm,
		State: &State{
			AddPacket: func(cmd string, dataHex string, callbackID int64) {
				packets = append(packets, struct {
					cmd        string
					dataHex    string
					callbackID int64
				}{cmd: cmd, dataHex: dataHex, callbackID: callbackID})
			},
		},
	}
	handler, ok := registry.Void("com/tencent/mobileqq/channel/ChannelProxy->sendMessage(Ljava/lang/String;[BJ)V")
	if !ok {
		t.Fatal("missing ChannelProxy.sendMessage handler")
	}
	cmd := vm.NewObject(vm.ResolveClass("java/lang/String"), "wtlogin.login")
	body := vm.NewObject(vm.ResolveClass("[B"), []byte{0x01, 0x02, 0xff})
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(cmd), uint64(body), 1234})
	handler(ctx)
	if len(packets) != 1 {
		t.Fatalf("packet count = %d", len(packets))
	}
	if packets[0].cmd != "wtlogin.login" || packets[0].dataHex != "0102ff" || packets[0].callbackID != 1234 {
		t.Fatalf("packet = %+v", packets[0])
	}

	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(cmd), uint64(body), uint64(^uint64(0))})
	handler(ctx)
	if len(packets) != 1 {
		t.Fatalf("callback -1 should be ignored, packets = %+v", packets)
	}

	inner, ok := registry.Void("com/tencent/mobileqq/channel/ChannelProxy->sendMessageInner(Ljava/lang/String;[BJ)V")
	if !ok {
		t.Fatal("missing ChannelProxy.sendMessageInner handler")
	}
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(cmd), uint64(body), 5678})
	inner(ctx)
	if len(packets) != 2 {
		t.Fatalf("sendMessageInner should append packet, packets = %+v", packets)
	}
	if packets[1].cmd != "wtlogin.login" || packets[1].dataHex != "0102ff" || packets[1].callbackID != 5678 {
		t.Fatalf("sendMessageInner packet = %+v", packets[1])
	}

	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(cmd), uint64(body), uint64(^uint64(0))})
	inner(ctx)
	if len(packets) != 2 {
		t.Fatalf("sendMessageInner callback -1 should be ignored, packets = %+v", packets)
	}
}

func TestIFEKitLogRecordsOnlyWhenVerbose(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	logs := map[string]any{}
	ctx := &CallContext{
		VM: vm,
		State: &State{
			SetGlobal: func(key string, value any) { logs[key] = value },
			GetGlobal: func(key string) (any, bool) {
				value, ok := logs[key]
				return value, ok
			},
		},
	}
	info, ok := registry.Void("com/tencent/mobileqq/fe/IFEKitLog->i(Ljava/lang/String;ILjava/lang/String;)V")
	if !ok {
		t.Fatal("missing IFEKitLog info handler")
	}
	tag := vm.NewObject(vm.ResolveClass("java/lang/String"), "FEKit")
	msg := vm.NewObject(vm.ResolveClass("java/lang/String"), "ready")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(tag), 0, uint64(msg)})
	info(ctx)
	if _, ok := logs["IFEKitLogs"]; ok {
		t.Fatal("IFEKitLog should not record when verbose is false")
	}

	ctx.State.Verbose = true
	info(ctx)
	errLog, _ := registry.Void("com/tencent/mobileqq/fe/IFEKitLog->e(Ljava/lang/String;ILjava/lang/String;)V")
	msg = vm.NewObject(vm.ResolveClass("java/lang/String"), "failed")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(tag), 0, uint64(msg)})
	errLog(ctx)

	got := logs["IFEKitLogs"].([]IFEKitLogEntry)
	if len(got) != 2 {
		t.Fatalf("IFEKitLogs len = %d", len(got))
	}
	if got[0].Level != "info" || got[0].Tag != "FEKit" || got[0].Message != "ready" || got[0].Text != "FEKitinfo: ready" {
		t.Fatalf("info log = %#v", got[0])
	}
	if got[1].Level != "error" || got[1].Text != "FEKiterror: failed" {
		t.Fatalf("error log = %#v", got[1])
	}
}

func TestDtnInitLogHandlerExists(t *testing.T) {
	registry := NewDefaultRegistry()
	handler, ok := registry.Void("com/tencent/mobileqq/dt/Dtn->initLog(Lcom/tencent/mobileqq/fe/IFEKitLog;)V")
	if !ok {
		t.Fatal("missing Dtn.initLog handler")
	}
	handler(&CallContext{})
}

func TestRegistryIncludesMigratedKotlinHandlers(t *testing.T) {
	registry := NewDefaultRegistry()
	for _, sig := range []string{
		"java/lang/ClassLoader->getSystemClassLoader()Ljava/lang/ClassLoader;",
		"com/tencent/mobileqq/qsec/qsecest/QsecEst->p(Landroid/content/Context;I)Ljava/lang/String;",
		"com/tencent/secprotocol/t/s->c(Landroid/content/Context;)Ljava/lang/String;",
		"com/tencent/secprotocol/t/s->d(Landroid/content/Context;)Ljava/lang/String;",
	} {
		if _, ok := registry.StaticObject(sig); !ok {
			t.Fatalf("missing static object handler %s", sig)
		}
	}
	for _, sig := range []string{
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_uin:Ljava/lang/String;",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_seed:Ljava/lang/String;",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_guid:Ljava/lang/String;",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_o3did:Ljava/lang/String;",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_q36:Ljava/lang/String;",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_qua:Ljava/lang/String;",
	} {
		if _, ok := registry.StaticField(sig); !ok {
			t.Fatalf("missing static field handler %s", sig)
		}
	}
	for _, sig := range []string{
		"android/content/pm/PackageManager->getPackageUid(Ljava/lang/String;I)I",
	} {
		if _, ok := registry.Int(sig); !ok {
			t.Fatalf("missing int handler %s", sig)
		}
	}
	for _, sig := range []string{
		"com/tencent/mobileqq/dt/app/Dtc->mmKVSaveValue(Ljava/lang/String;Ljava/lang/String;)V",
		"com/tencent/mobileqq/dt/app/Dtc->mmKVQsecSaveValue(Ljava/lang/String;Ljava/lang/String;)V",
		"com/tencent/mobileqq/dt/app/Dtc->mmKVQsecSaveValue(Ljava/lang/String;[B)V",
	} {
		if _, ok := registry.StaticVoid(sig); !ok {
			t.Fatalf("missing static void handler %s", sig)
		}
	}
	for _, sig := range []string{
		"java/util/ArrayList->add(Ljava/lang/Object;)Z",
	} {
		if _, ok := registry.Boolean(sig); !ok {
			t.Fatalf("missing boolean handler %s", sig)
		}
	}
	if _, ok := registry.StaticBoolean("com/tencent/mobileqq/dt/app/Dtc->hasDoItOnceDaily(Ljava/lang/String;)Z"); !ok {
		t.Fatal("missing hasDoItOnceDaily handler")
	}
}

func TestAndroidSDKFieldsUseProfileValues(t *testing.T) {
	registry := NewDefaultRegistry()
	staticSDK, ok := registry.StaticIntField("android/os/Build$VERSION->SDK_INT:I")
	if !ok {
		t.Fatal("missing Build.VERSION.SDK_INT field")
	}
	if got := staticSDK(&CallContext{}); got != profile.BuildSDKInt {
		t.Fatalf("SDK_INT = %d, want %d", got, profile.BuildSDKInt)
	}
	targetSDK, ok := registry.IntField("android/content/pm/ApplicationInfo->targetSdkVersion:I")
	if !ok {
		t.Fatal("missing ApplicationInfo.targetSdkVersion field")
	}
	if got := targetSDK(&CallContext{}); got != profile.ApplicationTargetSDKVersion {
		t.Fatalf("targetSdkVersion = %d, want %d", got, profile.ApplicationTargetSDKVersion)
	}
}
