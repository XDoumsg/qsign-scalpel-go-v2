package jni

import (
	"github.com/sisi0318/gonidbg/dvm"
	"qsign/internal/profile"
	"testing"
)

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
		t.Fatalf("acquireContentProviderClient = %#v, want nil", got)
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
