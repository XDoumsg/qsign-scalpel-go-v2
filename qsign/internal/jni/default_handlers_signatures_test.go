package jni

import (
	"github.com/sisi0318/gonidbg/dvm"
	"os"
	"qsign/internal/profile"
	"sort"
	"strings"
	"testing"
)

func TestDefaultRegistryCoversReferenceQSecJniSignatures(t *testing.T) {
	referenceSignatures := signatureSet(referenceQSecJniSignatures())
	goSignatures := signatureSet(NewDefaultRegistry().RegisteredSignatures())

	var missing []string
	overrideSignatures := map[string]bool{
		"java/io/File->canRead()Z": true,
		"com/tencent/mobileqq/dt/app/Dtc->systemGetsafe(Ljava/lang/String;)Ljava/lang/String": true,
	}
	for sig := range referenceSignatures {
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
		"android/os/Build$VERSION->SDK_INT:I": true,
		"android/provider/Settings$System->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;": true,
		"java/lang/String-><init>([BLjava/lang/String;)V":                                                                    true,
		"java/io/File->getAbsolutePath()Ljava/lang/String;":                                                                  true,
		"android/content/ContentProviderClient->release()Z":                                                                  true,
		"android/content/ContentProviderClient->close()V":                                                                    true,
		"com/tencent/mobileqq/dt/Dtn->initLog(Lcom/tencent/mobileqq/fe/IFEKitLog;)V":                                         true,
		"com/tencent/mobileqq/dt/app/Dtc->getAndroidID(Ljava/lang/String;)Ljava/lang/String;":                                true,
		"com/tencent/mobileqq/dt/app/Dtc->getBluetoothInfo()Ljava/lang/String;":                                              true,
		"com/tencent/mobileqq/dt/app/Dtc->getDisplayInfo(Ljava/lang/String;)Ljava/lang/String;":                              true,
		"com/tencent/mobileqq/dt/app/Dtc->getLoginUins(Ljava/lang/String;)Ljava/lang/String;":                                true,
		"com/tencent/mobileqq/dt/app/Dtc->getNetworkInterfaceNames()Ljava/lang/String;":                                      true,
		"com/tencent/mobileqq/dt/app/Dtc->systemGetsafe(Ljava/lang/String;)Ljava/lang/String;":                               true,
		"com/tencent/mobileqq/sign/QQSecuritySign$SignResult-><init>()V":                                                     true,
		"com/tencent/mobileqq/sign/QQSecuritySign$SignResult->extra:[B":                                                      true,
		"com/tencent/mobileqq/sign/QQSecuritySign$SignResult->sign:[B":                                                       true,
		"com/tencent/mobileqq/sign/QQSecuritySign$SignResult->token:[B":                                                      true,
	}
	for sig := range goSignatures {
		if !referenceSignatures[sig] && !allowedExtra[sig] {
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

func signatureSet(values []string) map[string]bool {
	out := make(map[string]bool, len(values))
	for _, value := range values {
		out[value] = true
	}
	return out
}

func referenceQSecJniSignatures() []string {
	return []string{
		"android/content/ContentResolver->acquireContentProviderClient(Ljava/lang/String;)Landroid/content/ContentProviderClient;",
		"android/content/Context->getApplicationInfo()Landroid/content/pm/ApplicationInfo;",
		"android/content/Context->getContentResolver()Landroid/content/ContentResolver;",
		"android/content/Context->getExternalFilesDir(Ljava/lang/String;)Ljava/io/File;",
		"android/content/Context->getFilesDir()Ljava/io/File;",
		"android/content/Context->getPackageName()Ljava/lang/String;",
		"android/content/Context->getPackageResourcePath()Ljava/lang/String;",
		"android/content/Context->toString()Ljava/lang/String;",
		"android/content/Intent-><init>(Ljava/lang/String;)V",
		"android/content/Intent->addCategory(Ljava/lang/String;)Landroid/content/Intent;",
		"android/content/pm/ApplicationInfo->nativeLibraryDir:Ljava/lang/String;",
		"android/content/pm/ApplicationInfo->targetSdkVersion:I",
		"android/content/pm/IPackageManager->getPackageGids(Ljava/lang/String;II)[I",
		"android/content/pm/PackageManager->getPackageGids(Ljava/lang/String;)[I",
		"android/content/pm/PackageManager->getPackageUid(Ljava/lang/String;I)I",
		"android/content/pm/PackageManager->queryIntentServices(Landroid/content/Intent;I)Ljava/util/List;",
		"android/os/Process->myUid()I",
		"com/tencent/mobileqq/channel/ChannelProxy->sendMessageInner(Ljava/lang/String;[BJ)V",
		"com/tencent/mobileqq/channel/ChannelProxy->sendMessage(Ljava/lang/String;[BJ)V",
		"com/tencent/mobileqq/dt/app/Dtc->getApkPath(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getAppInstallTime(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getAppVersionCode(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getAppVersionName(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getBatteryCap(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getDensity(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getFontDpi(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getIME(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getPluginInfo(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getPropSafe(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getScreenSize(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getStorage(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->getUid(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->hasDoItOnceDaily(Ljava/lang/String;)Z",
		"com/tencent/mobileqq/dt/app/Dtc->mmKVQsecSaveValue(Ljava/lang/String;Ljava/lang/String;)V",
		"com/tencent/mobileqq/dt/app/Dtc->mmKVQsecSaveValue(Ljava/lang/String;[B)V",
		"com/tencent/mobileqq/dt/app/Dtc->mmKVSaveValue(Ljava/lang/String;Ljava/lang/String;)V",
		"com/tencent/mobileqq/dt/app/Dtc->mmKVValue(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->mmQsecKVValue(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->mmQsecKVValueBytes(Ljava/lang/String;)[B",
		"com/tencent/mobileqq/dt/app/Dtc->saveList(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
		"com/tencent/mobileqq/dt/app/Dtc->systemGetSafe(Ljava/lang/String;)Ljava/lang/String;",
		"com/tencent/mobileqq/dt/app/Dtc->systemGetsafe(Ljava/lang/String;)Ljava/lang/String",
		"com/tencent/mobileqq/dt/model/FEBound->transform(I[B)[B",
		"com/tencent/mobileqq/fe/IFEKitLog->d(Ljava/lang/String;ILjava/lang/String;)V",
		"com/tencent/mobileqq/fe/IFEKitLog->e(Ljava/lang/String;ILjava/lang/String;)V",
		"com/tencent/mobileqq/fe/IFEKitLog->i(Ljava/lang/String;ILjava/lang/String;)V",
		"com/tencent/mobileqq/fe/utils/DeepSleepDetector->getCheckResult()Ljava/lang/String;",
		"com/tencent/mobileqq/fe/utils/DeepSleepDetector->stopCheck()V",
		"com/tencent/mobileqq/qsec/qsecest/QsecEst->p(Landroid/content/Context;I)Ljava/lang/String;",
		"com/tencent/mobileqq/qsec/qsecurity/QSec->getEstInfo()Ljava/lang/String;",
		"com/tencent/mobileqq/qsec/qsecurity/QSec->updateO3DID(Ljava/lang/String;)V",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_guid:Ljava/lang/String;",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_o3did:Ljava/lang/String;",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_q36:Ljava/lang/String;",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_qua:Ljava/lang/String;",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_seed:Ljava/lang/String;",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_uin:Ljava/lang/String;",
		"com/tencent/qqprotect/qsec/QSecFramework->goingUp(JJJJLjava/lang/Object;Ljava/lang/Object;[Ljava/lang/Object;[Ljava/lang/Object;)I",
		"com/tencent/secprotocol/ByteData->putUping(IIILjava/lang/Object;)V",
		"com/tencent/secprotocol/t/s->c(Landroid/content/Context;)Ljava/lang/String;",
		"com/tencent/secprotocol/t/s->d(Landroid/content/Context;)Ljava/lang/String;",
		"com/tencent/secprotocol/t/s->e(Landroid/content/Context;)I",
		"java/io/File-><init>(Ljava/lang/String;)V",
		"java/io/File->canRead()Z",
		"java/lang/ClassLoader->getSystemClassLoader()Ljava/lang/ClassLoader;",
		"java/lang/ClassLoader->loadClass(Ljava/lang/String;)Ljava/lang/Class;",
		"java/lang/StackTraceElement->getClassName()Ljava/lang/String;",
		"java/lang/StackTraceElement->getMethodName()Ljava/lang/String;",
		"java/lang/String->hashCode()I",
		"java/lang/Thread->currentThread()Ljava/lang/Thread;",
		"java/lang/Thread->getStackTrace()[Ljava/lang/StackTraceElement;",
		"java/lang/VMClassLoader->findLoadedClass(Ljava/lang/ClassLoader;Ljava/lang/String;)Ljava/lang/Class;",
		"java/util/ArrayList-><init>()V",
		"java/util/ArrayList->add(Ljava/lang/Object;)Z",
	}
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
	assertPanics(t, func() { handler(ctx) })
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
	assertPanics(t, func() { handler(ctx) })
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
	assertPanics(t, func() { handler(ctx) })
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
	assertPanics(t, func() { handler(ctx) })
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
