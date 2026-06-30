package jni

import (
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/sisi0318/gonidbg/dvm"

	"qsign/internal/profile"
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
	if got := qsecEstValue(ctx, 106); got != "" {
		t.Fatalf("unsupported id = %q", got)
	}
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
	if got := code(ctx); got != 0 {
		t.Fatalf("unsupported code = %d", got)
	}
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

func TestDefaultRegistryCoversKotlinQSecJniSignatures(t *testing.T) {
	kotlin := readKotlinQSecJni(t)
	kotlinSignatures := extractKotlinQSecJniSignatures(kotlin)
	goSignatures := signatureSet(NewDefaultRegistry().RegisteredSignatures())

	var missing []string
	overrideSignatures := map[string]bool{
		"java/io/File->canRead()Z": true,
		"com/tencent/mobileqq/dt/app/Dtc->systemGetsafe(Ljava/lang/String;)Ljava/lang/String": true,
	}
	for sig := range kotlinSignatures {
		if !goSignatures[sig] && !overrideSignatures[sig] {
			missing = append(missing, sig)
		}
	}
	sort.Strings(missing)
	if len(missing) != 0 {
		t.Fatalf("default registry is missing Kotlin QSecJni signatures:\n%s", strings.Join(missing, "\n"))
	}

	var extra []string
	allowedExtra := map[string]bool{
		"java/lang/String-><init>([BLjava/lang/String;)V":                                      true,
		"java/io/File->getAbsolutePath()Ljava/lang/String;":                                    true,
		"android/content/ContentProviderClient->release()Z":                                    true,
		"android/content/ContentProviderClient->close()V":                                      true,
		"com/tencent/mobileqq/dt/app/Dtc->systemGetsafe(Ljava/lang/String;)Ljava/lang/String;": true,
	}
	for sig := range goSignatures {
		if !kotlinSignatures[sig] && !allowedExtra[sig] {
			extra = append(extra, sig)
		}
	}
	sort.Strings(extra)
	if len(extra) != 0 {
		t.Fatalf("default registry contains unexpected signatures:\n%s", strings.Join(extra, "\n"))
	}
}

func TestAcceptMethodMatchesKotlinPackageBranches(t *testing.T) {
	registry := NewDefaultRegistry()
	qsecEstSig := "com/tencent/mobileqq/qsec/qsecest/QsecEst->p(Landroid/content/Context;I)Ljava/lang/String;"
	goingUpSig := "com/tencent/qqprotect/qsec/QSecFramework->goingUp(JJJJLjava/lang/Object;Ljava/lang/Object;[Ljava/lang/Object;[Ljava/lang/Object;)I"
	systemGetSafeTypo := "com/tencent/mobileqq/dt/app/Dtc->systemGetsafe(Ljava/lang/String;)Ljava/lang/String"
	systemGetSafeWithSemicolon := "com/tencent/mobileqq/dt/app/Dtc->systemGetsafe(Ljava/lang/String;)Ljava/lang/String;"

	mobileQQ := &CallContext{State: &State{Package: "com.tencent.mobileqq"}}
	tim := &CallContext{State: &State{Package: "com.tencent.tim"}}
	for _, sig := range []string{qsecEstSig, goingUpSig} {
		mobileQQ.Signature = sig
		if registry.MethodAcceptedContext(mobileQQ) {
			t.Fatalf("%s should be rejected for mobileqq", sig)
		}
		tim.Signature = sig
		if !registry.MethodAcceptedContext(tim) {
			t.Fatalf("%s should be accepted for tim", sig)
		}
	}

	if registry.MethodAccepted(systemGetSafeTypo) {
		t.Fatal("systemGetsafe typo without trailing semicolon should remain globally rejected")
	}
	if registry.MethodAccepted(systemGetSafeWithSemicolon) {
		t.Fatal("systemGetsafe typo with trailing semicolon should also be rejected by Go's JNI signature form")
	}
}

func TestPackageManagerUIDMatchesKotlinExceptionBranch(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	handler, ok := registry.Int("android/content/pm/PackageManager->getPackageUid(Ljava/lang/String;I)I")
	if !ok {
		t.Fatal("missing getPackageUid handler")
	}

	qq := vm.NewObject(vm.ResolveClass("java/lang/String"), profile.DefaultPackageName)
	ctx := &CallContext{
		VM:    vm,
		State: &State{Package: "com.tencent.tim", UID: 10123},
		Args:  dvm.NewVaList(vm, []uint64{uint64(qq), 0}),
	}
	if got := handler(ctx); got != 10123 {
		t.Fatalf("mobileqq uid = %d, want 10123", got)
	}
	if vm.ExceptionCheck() {
		t.Fatal("mobileqq uid should not set a pending exception")
	}

	tim := vm.NewObject(vm.ResolveClass("java/lang/String"), "com.tencent.tim")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(tim), 0})
	if got := handler(ctx); got != 0 {
		t.Fatalf("tim uid = %d, want 0", got)
	}
	if !vm.ExceptionCheck() {
		t.Fatal("non-mobileqq uid should set a pending NameNotFound exception")
	}
	vm.ExceptionClear()
	if vm.ExceptionCheck() {
		t.Fatal("ExceptionClear should clear pending exception")
	}
}

func TestPackageManagerGIDsSetPendingException(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	packageName := vm.NewObject(vm.ResolveClass("java/lang/String"), "com.tencent.tim")
	ctx := &CallContext{VM: vm, Args: dvm.NewVaList(vm, []uint64{uint64(packageName), 0, 0})}
	for _, sig := range []string{
		"android/content/pm/PackageManager->getPackageGids(Ljava/lang/String;)[I",
		"android/content/pm/IPackageManager->getPackageGids(Ljava/lang/String;II)[I",
	} {
		handler, ok := registry.Object(sig)
		if !ok {
			t.Fatalf("missing %s handler", sig)
		}
		if got := handler(ctx); got != nil {
			t.Fatalf("%s = %#v, want nil", sig, got)
		}
		if !vm.ExceptionCheck() {
			t.Fatalf("%s should set pending NameNotFound exception", sig)
		}
		vm.ExceptionClear()
	}
}

func readKotlinQSecJni(t *testing.T) string {
	t.Helper()
	paths := []string{
		"../../../KQUnidbg/qsign/src/main/kotlin/org/open/kqunidbg/unidbg/env/QSecJni.kt",
		"../../../../KQUnidbg/qsign/src/main/kotlin/org/open/kqunidbg/unidbg/env/QSecJni.kt",
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err == nil {
			return string(data)
		}
	}
	t.Fatal("unable to read Kotlin QSecJni.kt from known relative paths")
	return ""
}

func extractKotlinQSecJniSignatures(source string) map[string]bool {
	re := regexp.MustCompile(`"([A-Za-z0-9_/$(\\$)]+->[A-Za-z0-9_$(\\$)<>]+(?::[A-Za-z0-9_/$(\\$);\[]+|[([][^"]*)?)"`)
	signatures := map[string]bool{}
	for _, match := range re.FindAllStringSubmatch(source, -1) {
		sig := strings.ReplaceAll(match[1], `\$`, "$")
		if !strings.Contains(sig, "->") || strings.Contains(sig, "\n") {
			continue
		}
		signatures[sig] = true
	}
	return signatures
}

func signatureSet(values []string) map[string]bool {
	out := make(map[string]bool, len(values))
	for _, value := range values {
		out[value] = true
	}
	return out
}

func TestPackageAndApkHelpersUseState(t *testing.T) {
	ctx := &CallContext{
		VM:    dvm.NewVM(),
		State: &State{Package: "com.tencent.tim", Version: "3.5.2"},
	}
	if got := packageName(ctx); got != "com.tencent.tim" {
		t.Fatalf("packageName = %q", got)
	}
	if got := version(ctx); got != "3.5.2" {
		t.Fatalf("version = %q", got)
	}
	ctx.State.Version = ""
	if got := version(ctx); got != profile.DefaultQSignVersion {
		t.Fatalf("default version = %q", got)
	}
	if got := apkPath(ctx); got != "/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/com.tencent.tim-xJKJPVp9lorkCgR_w5zhyA==/base.apk" {
		t.Fatalf("apkPath = %q", got)
	}
}

func TestAndroidIDUsesState(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	ctx := &CallContext{
		VM:    vm,
		State: &State{AndroidID: "ABCDEF012345"},
	}
	handler, ok := registry.StaticObject("android/provider/Settings$System->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;")
	if !ok {
		t.Fatal("missing Settings.System.getString handler")
	}
	resolver := vm.NewObject(vm.ResolveClass("android/content/ContentResolver"), nil)
	key := vm.NewObject(vm.ResolveClass("java/lang/String"), "android_id")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(resolver), uint64(key)})
	if got := handler(ctx).Value; got != "abcdef012345" {
		t.Fatalf("android_id = %#v", got)
	}
	if vm.ExceptionCheck() {
		t.Fatal("android_id should not set a pending exception")
	}
	ctx.State.AndroidID = ""
	if got := handler(ctx).Value; got != profile.DefaultSmokeInputProfile().AndroidID {
		t.Fatalf("default android_id = %#v", got)
	}
	other := vm.NewObject(vm.ResolveClass("java/lang/String"), "other")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(resolver), uint64(other)})
	if got := handler(ctx).Value; got != "" {
		t.Fatalf("other setting = %#v", got)
	}
	if !vm.ExceptionCheck() {
		t.Fatal("unsupported setting should set a pending exception")
	}
	vm.ExceptionClear()
}

func TestContextGetFilesDirUsesKotlinVersionClassBranch(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	ctx := &CallContext{
		VM:    vm,
		State: &State{Package: "com.tencent.tim", Version: "3.5.1"},
	}
	handler, ok := registry.Object("android/content/Context->getFilesDir()Ljava/io/File;")
	if !ok {
		t.Fatal("missing Context.getFilesDir handler")
	}
	got := handler(ctx)
	if got.Value != profile.FilesDir("com.tencent.tim") {
		t.Fatalf("3.5.1 files dir value = %#v", got.Value)
	}
	if got.Class.Name != "android/content/Context" || got.Class.Super == nil || got.Class.Super.Name != "java/io/File" {
		t.Fatalf("3.5.1 files dir class = %s super=%v", got.Class.Name, got.Class.Super)
	}

	vm = dvm.NewVM()
	ctx = &CallContext{
		VM:    vm,
		State: &State{Package: "com.tencent.tim", Version: "9.1.16"},
	}
	got = handler(ctx)
	if got.Value != profile.FilesDir("com.tencent.tim") {
		t.Fatalf("default files dir value = %#v", got.Value)
	}
	if got.Class.Name != "java/io/File" || got.Class.Super == nil || got.Class.Super.Name != "android/content/Context" {
		t.Fatalf("default files dir class = %s super=%v", got.Class.Name, got.Class.Super)
	}
}

func TestFileGetAbsolutePathMatchesKotlinAbstractJni(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	handler, ok := registry.Object("java/io/File->getAbsolutePath()Ljava/lang/String;")
	if !ok {
		t.Fatal("missing File.getAbsolutePath handler")
	}

	ctx := &CallContext{
		VM:     vm,
		Object: &dvm.Object{Class: vm.ResolveClass("java/io/File"), Value: profile.FilesDir("com.tencent.mobileqq")},
	}
	got := handler(ctx)
	if got.Class.Name != "java/lang/String" || got.Value != profile.FilesDir("com.tencent.mobileqq") {
		t.Fatalf("absolute android path = class %s value %#v", got.Class.Name, got.Value)
	}

	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	ctx.Object = &dvm.Object{Class: vm.ResolveClass("java/io/File"), Value: "relative.txt"}
	if got := handler(ctx).Value; got != cwd+"/relative.txt" {
		t.Fatalf("relative path = %#v, want %q", got, cwd+"/relative.txt")
	}
}

func TestDtcAppVersionHandlersUseStateAndEmptyKey(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	ctx := &CallContext{
		VM:    vm,
		State: &State{Version: "3.5.2", Code: "345971138", EpochMS: 1673390476000},
	}
	key := vm.NewObject(vm.ResolveClass("java/lang/String"), "empty")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	cases := map[string]string{
		"com/tencent/mobileqq/dt/app/Dtc->getAppVersionName(Ljava/lang/String;)Ljava/lang/String;": "3.5.2",
		"com/tencent/mobileqq/dt/app/Dtc->getAppVersionCode(Ljava/lang/String;)Ljava/lang/String;": "345971138",
		"com/tencent/mobileqq/dt/app/Dtc->getAppInstallTime(Ljava/lang/String;)Ljava/lang/String;": "1673390466000",
		"com/tencent/mobileqq/dt/app/Dtc->getDensity(Ljava/lang/String;)Ljava/lang/String;":        "1.3125",
		"com/tencent/mobileqq/dt/app/Dtc->getFontDpi(Ljava/lang/String;)Ljava/lang/String;":        "1.3125",
	}
	for sig, want := range cases {
		handler, ok := registry.StaticObject(sig)
		if !ok {
			t.Fatalf("missing handler %s", sig)
		}
		if got := handler(ctx).Value; got != want {
			t.Fatalf("%s = %#v, want %q", sig, got, want)
		}
	}

	badKey := vm.NewObject(vm.ResolveClass("java/lang/String"), "unexpected")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(badKey)})
	handler, _ := registry.StaticObject("com/tencent/mobileqq/dt/app/Dtc->getAppVersionName(Ljava/lang/String;)Ljava/lang/String;")
	if got := handler(ctx).Value; got != "" {
		t.Fatalf("unsupported key = %#v", got)
	}
	if !vm.ExceptionCheck() {
		t.Fatal("unsupported DTC empty-key branch should set pending exception")
	}
	vm.ExceptionClear()
	ctx.State.EpochMS = 0
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	handler, _ = registry.StaticObject("com/tencent/mobileqq/dt/app/Dtc->getAppInstallTime(Ljava/lang/String;)Ljava/lang/String;")
	if got := handler(ctx).Value; got != profile.DefaultDTCProfile().AppInstallTime {
		t.Fatalf("install time fallback = %#v", got)
	}
}

func TestDtcGetPropSafeUsesProfileAndDiagnostics(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	ctx := &CallContext{VM: vm}
	handler, ok := registry.StaticObject("com/tencent/mobileqq/dt/app/Dtc->getPropSafe(Ljava/lang/String;)Ljava/lang/String;")
	if !ok {
		t.Fatal("missing getPropSafe handler")
	}

	key := vm.NewObject(vm.ResolveClass("java/lang/String"), "ro.build.id")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	if got := handler(ctx).Value; got != "TKQ1.220905.001" {
		t.Fatalf("ro.build.id = %#v", got)
	}

	key = vm.NewObject(vm.ResolveClass("java/lang/String"), "unexpected")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	if got := handler(ctx).Value; got != "" {
		t.Fatalf("unsupported prop = %#v", got)
	}
	if !vm.ExceptionCheck() {
		t.Fatal("unsupported prop should set pending exception")
	}
	vm.ExceptionClear()
}

func TestDtcSystemGetSafeUsesProfileAndDiagnostics(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	ctx := &CallContext{VM: vm}
	handler, ok := registry.StaticObject("com/tencent/mobileqq/dt/app/Dtc->systemGetSafe(Ljava/lang/String;)Ljava/lang/String;")
	if !ok {
		t.Fatal("missing systemGetSafe handler")
	}

	key := vm.NewObject(vm.ResolveClass("java/lang/String"), "java.vm.version")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	if got := handler(ctx).Value; got != "2.1.0" {
		t.Fatalf("java.vm.version = %#v", got)
	}

	key = vm.NewObject(vm.ResolveClass("java/lang/String"), "unexpected")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	if got := handler(ctx).Value; got != "" {
		t.Fatalf("unsupported system key = %#v", got)
	}
	if !vm.ExceptionCheck() {
		t.Fatal("unsupported systemGetSafe key should set pending exception")
	}
	vm.ExceptionClear()
}

func TestDtcDirectProfileHandlersUseKotlinLiterals(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	ctx := &CallContext{
		VM:    vm,
		State: &State{Package: "com.tencent.tim", UID: 10123},
	}
	key := vm.NewObject(vm.ResolveClass("java/lang/String"), "empty")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	cases := map[string]string{
		"com/tencent/mobileqq/dt/app/Dtc->getScreenSize(Ljava/lang/String;)Ljava/lang/String;": "[800,1217]",
		"com/tencent/mobileqq/dt/app/Dtc->getStorage(Ljava/lang/String;)Ljava/lang/String;":    "137438953471",
		"com/tencent/mobileqq/dt/app/Dtc->getIME(Ljava/lang/String;)Ljava/lang/String;":        "com.netease.nemu_vinput.nemu/com.android.inputmethodcommon.SoftKeyboard",
		"com/tencent/mobileqq/dt/app/Dtc->getUid(Ljava/lang/String;)Ljava/lang/String;":        "10123",
		"com/tencent/mobileqq/dt/app/Dtc->getApkPath(Ljava/lang/String;)Ljava/lang/String;":    profile.APKPath("com.tencent.tim"),
		"com/tencent/mobileqq/dt/app/Dtc->getBatteryCap(Ljava/lang/String;)Ljava/lang/String;": "",
		"com/tencent/mobileqq/dt/app/Dtc->getPluginInfo(Ljava/lang/String;)Ljava/lang/String;": "adb|1|[com.android.settings:无障碍功能菜单]|[]|0|-1",
	}
	for sig, want := range cases {
		handler, ok := registry.StaticObject(sig)
		if !ok {
			t.Fatalf("missing handler %s", sig)
		}
		if got := handler(ctx).Value; got != want {
			t.Fatalf("%s = %#v, want %q", sig, got, want)
		}
	}
}

func TestMMKVValueUsesKotlinStateBackedBranches(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	globals := map[string]any{
		"qimei36": "q36-global",
	}
	ctx := &CallContext{
		VM: vm,
		State: &State{
			Qimei36:    "q36-state",
			Version:    "9.1.16",
			RandomSeed: "seed-a",
			GetGlobal: func(key string) (any, bool) {
				value, ok := globals[key]
				return value, ok
			},
		},
	}
	handler, ok := registry.StaticObject("com/tencent/mobileqq/dt/app/Dtc->mmKVValue(Ljava/lang/String;)Ljava/lang/String;")
	if !ok {
		t.Fatal("missing mmKVValue handler")
	}

	key := vm.NewObject(vm.ResolveClass("java/lang/String"), "DeviceToken-qimei36-V001")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	if got := handler(ctx).Value; got != "q36-global" {
		t.Fatalf("qimei36 from global = %#v", got)
	}
	delete(globals, "qimei36")
	if got := handler(ctx).Value; got != "q36-state" {
		t.Fatalf("qimei36 from state = %#v", got)
	}

	globals["o3_switch_Xwid"] = "0"
	key = vm.NewObject(vm.ResolveClass("java/lang/String"), "o3_xwid_switch")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	if got := handler(ctx).Value; got != "0" {
		t.Fatalf("o3 switch = %#v", got)
	}

	key = vm.NewObject(vm.ResolveClass("java/lang/String"), "MQQ_SP_DEVICETOKEN_DID_DEVICEIDUUID_202207072241")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	wantDeviceUUID := profile.DeterministicUUID("mmkv-device-uuid:seed-a") + "|9.1.16"
	if got := handler(ctx).Value; got != wantDeviceUUID {
		t.Fatalf("device uuid = %#v, want %q", got, wantDeviceUUID)
	}
	ctx.State.RandomSeed = ""
	wantDeviceUUID = profile.DefaultDeviceUUID + "|9.1.16"
	if got := handler(ctx).Value; got != wantDeviceUUID {
		t.Fatalf("device uuid fallback = %#v, want %q", got, wantDeviceUUID)
	}
	ctx.State.RandomSeed = "seed-a"
	globals["MQQ_SP_DEVICETOKEN_DID_DEVICEIDUUID_202207072241"] = "uuid-global|9.1.16"
	if got := handler(ctx).Value; got != "uuid-global|9.1.16" {
		t.Fatalf("device uuid global = %#v", got)
	}

	key = vm.NewObject(vm.ResolveClass("java/lang/String"), "write1-wvuuid-V001")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	if got := handler(ctx).Value; got != profile.DeterministicUUID("mmkv-wvuuid:seed-a") {
		t.Fatalf("wvuuid seeded = %#v", got)
	}
	ctx.State.RandomSeed = ""
	if got := handler(ctx).Value; got != profile.DefaultWVUUID {
		t.Fatalf("wvuuid fallback = %#v", got)
	}
	ctx.State.RandomSeed = "seed-a"
	globals["write1-wvuuid-V001"] = "wv-global"
	if got := handler(ctx).Value; got != "wv-global" {
		t.Fatalf("wvuuid global = %#v", got)
	}

	key = vm.NewObject(vm.ResolveClass("java/lang/String"), "unexpected")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	if got := handler(ctx).Value; got != "" {
		t.Fatalf("unsupported mmKVValue = %#v", got)
	}
	if !vm.ExceptionCheck() {
		t.Fatal("unsupported mmKVValue should set pending exception")
	}
	vm.ExceptionClear()
	key = vm.NewObject(vm.ResolveClass("java/lang/String"), "o3_switch_XXSignPerfTest")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	if got := handler(ctx).Value; got != "" {
		t.Fatalf("qsec-only key through mmKVValue = %#v", got)
	}
	if !vm.ExceptionCheck() {
		t.Fatal("qsec-only key through mmKVValue should set pending exception")
	}
	vm.ExceptionClear()

	qsec, ok := registry.StaticObject("com/tencent/mobileqq/dt/app/Dtc->mmQsecKVValue(Ljava/lang/String;)Ljava/lang/String;")
	if !ok {
		t.Fatal("missing mmQsecKVValue handler")
	}
	for _, tc := range []struct {
		key  string
		want string
	}{
		{key: "o3_switch_XXSignPerfTest", want: ""},
		{key: "bootrecord@202407251547", want: ""},
		{key: "HighReliabilityReporterCache", want: ""},
		{key: "QSEC.P.CONFIG.module.20240618", want: "0"},
		{key: "ASSIST-LIST-20241209", want: "[]"},
	} {
		key = vm.NewObject(vm.ResolveClass("java/lang/String"), tc.key)
		ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
		if got := qsec(ctx).Value; got != tc.want {
			t.Fatalf("mmQsecKVValue(%s) = %#v, want %q", tc.key, got, tc.want)
		}
	}
	key = vm.NewObject(vm.ResolveClass("java/lang/String"), "unexpected")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	if got := qsec(ctx).Value; got != "" {
		t.Fatalf("unsupported mmQsecKVValue = %#v", got)
	}
	if !vm.ExceptionCheck() {
		t.Fatal("unsupported mmQsecKVValue should set pending exception")
	}
	vm.ExceptionClear()
	key = vm.NewObject(vm.ResolveClass("java/lang/String"), "DeviceToken-APN-V001")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key)})
	if got := qsec(ctx).Value; got != "" {
		t.Fatalf("mmkv-only key through mmQsecKVValue = %#v", got)
	}
	if !vm.ExceptionCheck() {
		t.Fatal("mmkv-only key through mmQsecKVValue should set pending exception")
	}
	vm.ExceptionClear()
}

func TestMMKVTimeDerivedBranchesUseEpoch(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	ctx := &CallContext{
		VM:    vm,
		State: &State{EpochMS: 1673390476000},
	}
	mmkv, ok := registry.StaticObject("com/tencent/mobileqq/dt/app/Dtc->mmKVValue(Ljava/lang/String;)Ljava/lang/String;")
	if !ok {
		t.Fatal("missing mmKVValue handler")
	}
	qsec, ok := registry.StaticObject("com/tencent/mobileqq/dt/app/Dtc->mmQsecKVValue(Ljava/lang/String;)Ljava/lang/String;")
	if !ok {
		t.Fatal("missing mmQsecKVValue handler")
	}
	for _, key := range []string{"SensorList-20231221", "FONT-LIST-20231221"} {
		keyObj := vm.NewObject(vm.ResolveClass("java/lang/String"), key)
		ctx.Args = dvm.NewVaList(vm, []uint64{uint64(keyObj)})
		if got := mmkv(ctx).Value; got != "bbf3f15dfbffedcac3030fbd619f64e5" {
			t.Fatalf("mmKVValue(%s) = %#v", key, got)
		}
		if got := qsec(ctx).Value; got != "bbf3f15dfbffedcac3030fbd619f64e5" {
			t.Fatalf("mmQsecKVValue(%s) = %#v", key, got)
		}
	}

	keyObj := vm.NewObject(vm.ResolveClass("java/lang/String"), "SYSTEM_STARTTIME-20240104")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(keyObj)})
	if got := mmkv(ctx).Value; got != "1673390326000" {
		t.Fatalf("mmKVValue system start = %#v", got)
	}
	if got := qsec(ctx).Value; got != "1673379024581" {
		t.Fatalf("mmQsecKVValue system start = %#v", got)
	}

	ctx.State.EpochMS = 0
	if got := mmkv(ctx).Value; got != "1673390376000" {
		t.Fatalf("zero epoch fallback = %#v", got)
	}
}

func TestDeepSleepDetectorUsesRandomSeed(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	handler, ok := registry.StaticObject("com/tencent/mobileqq/fe/utils/DeepSleepDetector->getCheckResult()Ljava/lang/String;")
	if !ok {
		t.Fatal("missing DeepSleepDetector handler")
	}
	ctx := &CallContext{VM: vm, State: &State{}}
	if got := handler(ctx).Value; got != "0.05" {
		t.Fatalf("default deep sleep = %#v", got)
	}
	ctx.State.RandomSeed = "seed-a"
	if got := handler(ctx).Value; got != "0.031" {
		t.Fatalf("seeded deep sleep = %#v", got)
	}
	ctx.State.RandomSeed = "seed-b"
	if got := handler(ctx).Value; got != "0.078" {
		t.Fatalf("second seeded deep sleep = %#v", got)
	}
}

func TestSignStackTraceUsesKotlinVersionClassBranch(t *testing.T) {
	call := "sign"
	ctx := &CallContext{State: &State{
		Version: "9.1.16",
		Call: func() string {
			return call
		},
	}}
	frames, ok := stackTraceForCall(ctx)
	if !ok {
		t.Fatal("sign stack should be supported")
	}
	if got := frames[5].ClassName; got != "com.tencent.mobileqq.msf.core.d0.a" {
		t.Fatalf("new sign stack frame = %q", got)
	}

	ctx.State.Version = "9.0.65"
	frames, ok = stackTraceForCall(ctx)
	if !ok {
		t.Fatal("sign stack should be supported")
	}
	if got := frames[5].ClassName; got != "com.tencent.mobileqq.msf.core.a0.a" {
		t.Fatalf("base sign stack frame = %q", got)
	}
	ctx.State.Version = "8.9.99"
	frames, ok = stackTraceForCall(ctx)
	if !ok {
		t.Fatal("sign stack should be supported")
	}
	if got := frames[5].ClassName; got != "com.tencent.mobileqq.msf.core.a0.a" {
		t.Fatalf("old sign stack frame = %q", got)
	}
}

func TestStackTraceRejectsUnknownCallLikeKotlin(t *testing.T) {
	ctx := &CallContext{State: &State{Call: func() string { return "" }}}
	if frames, ok := stackTraceForCall(ctx); ok || frames != nil {
		t.Fatalf("unknown stack call should be unsupported: frames=%+v ok=%v", frames, ok)
	}

	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	handler, ok := registry.Object("java/lang/Thread->getStackTrace()[Ljava/lang/StackTraceElement;")
	if !ok {
		t.Fatal("missing getStackTrace handler")
	}
	out := handler(&CallContext{VM: vm, State: ctx.State})
	if out == nil {
		t.Fatal("expected array object")
	}
	if refs, _ := out.Value.([]dvm.Ref); len(refs) != 0 {
		t.Fatalf("unknown stack call refs = %+v", refs)
	}
	if !vm.ExceptionCheck() {
		t.Fatal("unknown stack call should set a pending exception")
	}
}

func TestVersionGreaterThan(t *testing.T) {
	if !versionGreaterThan("9.1.16", "9.0.65") {
		t.Fatal("expected 9.1.16 > 9.0.65")
	}
	if versionGreaterThan("9.0.65", "9.0.65") {
		t.Fatal("expected equal versions to be false")
	}
	if versionGreaterThan("8.9.99", "9.0.65") {
		t.Fatal("expected 8.9.99 <= 9.0.65")
	}
	if !versionGreaterThan("9.0.66", "9.0.65") {
		t.Fatal("expected patch comparison")
	}
}

func TestKotlinKVSaveHandlersRoundTrip(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	globals := map[string]any{}
	ctx := &CallContext{
		VM: vm,
		State: &State{
			SetGlobal: func(key string, value any) { globals[key] = value },
			GetGlobal: func(key string) (any, bool) {
				value, ok := globals[key]
				return value, ok
			},
		},
	}

	key := vm.NewObject(vm.ResolveClass("java/lang/String"), "hello")
	value := vm.NewObject(vm.ResolveClass("java/lang/String"), "world")
	save, _ := registry.StaticVoid("com/tencent/mobileqq/dt/app/Dtc->mmKVSaveValue(Ljava/lang/String;Ljava/lang/String;)V")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(key), uint64(value)})
	save(ctx)
	if got := globals["hello"]; got != "world" {
		t.Fatalf("mmKVSaveValue = %#v", got)
	}

	qkey := vm.NewObject(vm.ResolveClass("java/lang/String"), "bytes")
	qvalue := vm.NewObject(vm.ResolveClass("[B"), []byte{1, 2, 3})
	saveBytes, _ := registry.StaticVoid("com/tencent/mobileqq/dt/app/Dtc->mmKVQsecSaveValue(Ljava/lang/String;[B)V")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(qkey), uint64(qvalue)})
	saveBytes(ctx)
	readBytes, _ := registry.StaticObject("com/tencent/mobileqq/dt/app/Dtc->mmQsecKVValueBytes(Ljava/lang/String;)[B")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(qkey)})
	out := readBytes(ctx)
	if got := out.Value.([]byte); len(got) != 3 || got[0] != 1 || got[1] != 2 || got[2] != 3 {
		t.Fatalf("mmQsecKVValueBytes = %#v", got)
	}
}

func TestFEBoundTransformUsesInjectedTransformer(t *testing.T) {
	registry := NewDefaultRegistry()
	handler, ok := registry.StaticObject("com/tencent/mobileqq/dt/model/FEBound->transform(I[B)[B")
	if !ok {
		t.Fatal("missing FEBound transform handler")
	}
	vm := dvm.NewVM()
	input := vm.NewObject(vm.ResolveClass("[B"), []byte{0x01, 0x02})
	globals := map[string]any{}
	ctx := &CallContext{
		VM:   vm,
		Args: dvm.NewVaList(vm, []uint64{1, uint64(input)}),
		State: &State{
			Version: "9.1.16",
			Transform: func(mode int32, data []byte) []byte {
				if mode != 1 {
					t.Fatalf("mode = %d, want 1", mode)
				}
				if string(data) != string([]byte{0x01, 0x02}) {
					t.Fatalf("data = %x", data)
				}
				return []byte{0xa0, 0xb0}
			},
			SetGlobal: func(key string, value any) { globals[key] = value },
		},
	}

	out := handler(ctx)
	if got := out.Value.([]byte); string(got) != string([]byte{0xa0, 0xb0}) {
		t.Fatalf("transform output = %x", got)
	}
	if got := globals["FEBound.transform.inputHex"]; got != "0102" {
		t.Fatalf("input global = %#v", got)
	}
}

func TestKotlinObjectAndBooleanHandlers(t *testing.T) {
	registry := NewDefaultRegistry()
	vm := dvm.NewVM()
	ctx := &CallContext{VM: vm, State: &State{Package: "com.tencent.mobileqq"}}

	currentThread, _ := registry.StaticObject("java/lang/Thread->currentThread()Ljava/lang/Thread;")
	thread := currentThread(ctx)
	if thread.Class.Name != "java/lang/Thread" || thread.Value != nil {
		t.Fatalf("currentThread = class %s value %#v", thread.Class.Name, thread.Value)
	}

	newIntent, _ := registry.NewObject("android/content/Intent-><init>(Ljava/lang/String;)V")
	action := vm.NewObject(vm.ResolveClass("java/lang/String"), "android.intent.action.TEST")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(action)})
	intent := newIntent(ctx)
	if got := intent.Value.(map[string]string)["action"]; got != "android.intent.action.TEST" {
		t.Fatalf("intent action = %q", got)
	}

	loadClass, _ := registry.Object("java/lang/ClassLoader->loadClass(Ljava/lang/String;)Ljava/lang/Class;")
	className := vm.NewObject(vm.ResolveClass("java/lang/String"), "java.lang.String")
	ctx.Object = &dvm.Object{Class: vm.ResolveClass("java/lang/ClassLoader"), Value: "system"}
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(className)})
	if got := loadClass(ctx).Value; got != "java.lang.String" {
		t.Fatalf("loadClass = %#v", got)
	}
	if vm.ExceptionCheck() {
		t.Fatal("loadClass with a non-empty name should not set a pending exception")
	}
	emptyClassName := vm.NewObject(vm.ResolveClass("java/lang/String"), "")
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(emptyClassName)})
	if got := loadClass(ctx).Value; got != nil {
		t.Fatalf("empty loadClass = %#v", got)
	}
	if !vm.ExceptionCheck() {
		t.Fatal("empty loadClass should set a pending ClassNotFound exception")
	}
	vm.ExceptionClear()
	for _, missing := range []string{
		"com.tencent.mobileqq.dt.Dc",
		"com.tencent.mobileqq.dt.Dte",
		"com.tencent.mobileqq.dt.app.Cbaz",
	} {
		className := vm.NewObject(vm.ResolveClass("java/lang/String"), missing)
		ctx.Args = dvm.NewVaList(vm, []uint64{uint64(className)})
		if got := loadClass(ctx).Value; got != nil {
			t.Fatalf("blocked loadClass(%s) = %#v", missing, got)
		}
		if !vm.ExceptionCheck() {
			t.Fatalf("blocked loadClass(%s) should set ClassNotFound", missing)
		}
		vm.ExceptionClear()
	}

	contextString, _ := registry.Object("android/content/Context->toString()Ljava/lang/String;")
	ctx.Object = &dvm.Object{Class: vm.ResolveClass("android/content/Context"), Value: "/data/user/0/com.tencent.mobileqq"}
	if got := contextString(ctx).Value; got != "/data/user/0/com.tencent.mobileqq" {
		t.Fatalf("context toString = %#v", got)
	}
	ctx.Object = &dvm.Object{Class: vm.ResolveClass("android/content/Context"), Value: nil}
	if got := contextString(ctx).Value; got != "android.content.Context" {
		t.Fatalf("nil context toString = %#v", got)
	}

	getPackageResourcePath, _ := registry.Object("android/content/Context->getPackageResourcePath()Ljava/lang/String;")
	apk := getPackageResourcePath(ctx)
	if apk.Class.Name != "java/lang/String" || apk.Value != profile.APKPath("com.tencent.mobileqq") {
		t.Fatalf("getPackageResourcePath = class %s value %#v", apk.Class.Name, apk.Value)
	}

	getContentResolver, _ := registry.Object("android/content/Context->getContentResolver()Landroid/content/ContentResolver;")
	resolver := getContentResolver(ctx)
	if resolver.Class.Name != "android/content/ContentResolver" || resolver.Value != nil {
		t.Fatalf("getContentResolver = class %s value %#v", resolver.Class.Name, resolver.Value)
	}
	acquireProvider, _ := registry.Object("android/content/ContentResolver->acquireContentProviderClient(Ljava/lang/String;)Landroid/content/ContentProviderClient;")
	if got := acquireProvider(ctx); got != nil {
		t.Fatalf("acquireContentProviderClient = %#v, want nil like KQUnidbg", got)
	}
	queryIntentServices, _ := registry.Object("android/content/pm/PackageManager->queryIntentServices(Landroid/content/Intent;I)Ljava/util/List;")
	services := queryIntentServices(ctx)
	if services.Class.Name != "java/util/List" {
		t.Fatalf("queryIntentServices class = %s", services.Class.Name)
	}
	if got := services.Value.([]any); len(got) != 0 {
		t.Fatalf("queryIntentServices list = %#v, want empty", got)
	}
	findLoadedClass, _ := registry.Object("java/lang/VMClassLoader->findLoadedClass(Ljava/lang/ClassLoader;Ljava/lang/String;)Ljava/lang/Class;")
	if got := findLoadedClass(ctx); got != nil {
		t.Fatalf("findLoadedClass = %#v, want nil", got)
	}

	add, _ := registry.Boolean("java/util/ArrayList->add(Ljava/lang/Object;)Z")
	item := vm.NewObject(vm.ResolveClass("java/lang/String"), "x")
	ctx.Object = &dvm.Object{Class: vm.ResolveClass("java/util/ArrayList"), Value: []any{}}
	ctx.Args = dvm.NewVaList(vm, []uint64{uint64(item)})
	if !add(ctx) {
		t.Fatal("expected ArrayList.add true")
	}
	if got := ctx.Object.Value.([]any); len(got) != 1 || got[0] != "x" {
		t.Fatalf("array list = %#v", got)
	}
}

func TestFileCanReadMatchesKotlinBlockedPathsBeforeFallback(t *testing.T) {
	vm := dvm.NewVM()
	j := NewQSecJni(NewDefaultRegistry(), &State{Package: "com.tencent.mobileqq"})
	for _, path := range []string{
		"\\data\\data\\com.tencent.mobileqq\\..",
		"/data/data/com.tencent.mobileqq/..",
		"/data/data/",
		"/data/data",
	} {
		obj := &dvm.Object{Class: vm.ResolveClass("java/io/File"), Value: path}
		if j.CallBooleanMethodV(vm, obj, "java/io/File->canRead()Z", nil) {
			t.Fatalf("canRead(%q) = true, want Kotlin blocked false", path)
		}
	}

	obj := &dvm.Object{Class: vm.ResolveClass("java/io/File"), Value: "/data/user/0/com.tencent.mobileqq/files"}
	if j.CallBooleanMethodV(vm, obj, "java/io/File->canRead()Z", nil) {
		t.Fatal("canRead regular path should return the JNI default false after unsupported fallback")
	}
	if !vm.ExceptionCheck() {
		t.Fatal("canRead regular path should set unsupported pending exception like Kotlin super fallback")
	}
	vm.ExceptionClear()
}

func TestQSecJniUnsupportedFallbackSetsPendingException(t *testing.T) {
	vm := dvm.NewVM()
	j := NewQSecJni(NewDefaultRegistry(), &State{Package: "com.tencent.mobileqq"})
	cls := vm.ResolveClass("com/example/Missing")
	obj := &dvm.Object{Class: cls, Value: nil}

	check := func(name string, call func()) {
		t.Helper()
		vm.ExceptionClear()
		call()
		if !vm.ExceptionCheck() {
			t.Fatalf("%s should set UnsupportedOperationException", name)
		}
		ex := vm.ExceptionOccurred()
		if ex == nil || ex.Class == nil || ex.Class.Name != "java/lang/UnsupportedOperationException" {
			t.Fatalf("%s exception = %#v", name, ex)
		}
		vm.ExceptionClear()
	}

	check("CallStaticObjectMethodV", func() {
		if got := j.CallStaticObjectMethodV(vm, cls, "com/example/Missing->object()Ljava/lang/String;", nil); got != nil {
			t.Fatalf("CallStaticObjectMethodV = %#v", got)
		}
	})
	check("CallStaticIntMethodV", func() {
		if got := j.CallStaticIntMethodV(vm, cls, "com/example/Missing->intValue()I", nil); got != 0 {
			t.Fatalf("CallStaticIntMethodV = %d", got)
		}
	})
	check("CallStaticBooleanMethodV", func() {
		if got := j.CallStaticBooleanMethodV(vm, cls, "com/example/Missing->bool()Z", nil); got {
			t.Fatal("CallStaticBooleanMethodV = true")
		}
	})
	check("CallStaticVoidMethodV", func() {
		j.CallStaticVoidMethodV(vm, cls, "com/example/Missing->voidValue()V", nil)
	})
	check("CallObjectMethodV", func() {
		if got := j.CallObjectMethodV(vm, obj, "com/example/Missing->object()Ljava/lang/String;", nil); got != nil {
			t.Fatalf("CallObjectMethodV = %#v", got)
		}
	})
	check("CallBooleanMethodV", func() {
		if got := j.CallBooleanMethodV(vm, obj, "com/example/Missing->bool()Z", nil); got {
			t.Fatal("CallBooleanMethodV = true")
		}
	})
	check("CallVoidMethodV", func() {
		j.CallVoidMethodV(vm, obj, "com/example/Missing->voidValue()V", nil)
	})
	check("CallIntMethodV", func() {
		if got := j.CallIntMethodV(vm, obj, "com/example/Missing->intValue()I", nil); got != 0 {
			t.Fatalf("CallIntMethodV = %d", got)
		}
	})
	check("NewObjectV", func() {
		if got := j.NewObjectV(vm, cls, "com/example/Missing-><init>()V", nil); got != nil {
			t.Fatalf("NewObjectV = %#v", got)
		}
	})
	check("GetStaticObjectField", func() {
		if got := j.GetStaticObjectField(vm, cls, "com/example/Missing->object:Ljava/lang/String;"); got != nil {
			t.Fatalf("GetStaticObjectField = %#v", got)
		}
	})
	check("GetStaticIntField", func() {
		if got := j.GetStaticIntField(vm, cls, "com/example/Missing->intValue:I"); got != 0 {
			t.Fatalf("GetStaticIntField = %d", got)
		}
	})
	check("GetObjectField", func() {
		if got := j.GetObjectField(vm, obj, "com/example/Missing->object:Ljava/lang/String;"); got != nil {
			t.Fatalf("GetObjectField = %#v", got)
		}
	})
	check("GetIntField", func() {
		if got := j.GetIntField(vm, obj, "com/example/Missing->intValue:I"); got != 0 {
			t.Fatalf("GetIntField = %d", got)
		}
	})
	check("SetObjectField", func() {
		j.SetObjectField(vm, obj, "com/example/Missing->object:Ljava/lang/String;", nil)
	})
}
