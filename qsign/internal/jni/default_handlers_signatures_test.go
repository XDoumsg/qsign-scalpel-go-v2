package jni

import (
	"github.com/sisi0318/gonidbg/dvm"
	"os"
	"qsign/internal/profile"
	"regexp"
	"sort"
	"strings"
	"testing"
)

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
		"com/tencent/mobileqq/dt/Dtn->initLog(Lcom/tencent/mobileqq/fe/IFEKitLog;)V":           true,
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
		"testdata/reference/QSecJni.kt",
		"../../testdata/reference/QSecJni.kt",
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
