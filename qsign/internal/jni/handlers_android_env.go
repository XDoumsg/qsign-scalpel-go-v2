package jni

import (
	"fmt"
	"os"
	"strings"

	"github.com/sisi0318/gonidbg/dvm"

	"qsign/internal/profile"
)

func registerAndroidHandlers(r *Registry) {
	r.RegisterStaticIntField("android/os/Build$VERSION->SDK_INT:I", func(ctx *CallContext) int32 {
		return profile.BuildSDKInt
	})
	r.RegisterIntField("android/content/pm/ApplicationInfo->targetSdkVersion:I", func(ctx *CallContext) int32 {
		return profile.ApplicationTargetSDKVersion
	})
	r.RegisterObjectField("android/content/pm/ApplicationInfo->nativeLibraryDir:Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: profile.NativeLibraryDir(packageName(ctx))}
	})
	r.RegisterNewObject("java/io/File-><init>(Ljava/lang/String;)V", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/io/File"), Value: ctx.Args.GetStringArg(0)}
	})
	r.RegisterObject("java/io/File->getAbsolutePath()Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: fileAbsolutePath(ctx)}
	})
	r.RegisterNewObject("android/content/Intent-><init>(Ljava/lang/String;)V", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("android/content/Intent"), Value: map[string]string{"action": ctx.Args.GetStringArg(0)}}
	})
	r.RegisterInt("android/content/pm/PackageManager->getPackageUid(Ljava/lang/String;I)I", func(ctx *CallContext) int32 {
		if ctx.Args.GetStringArg(0) == profile.DefaultPackageName {
			return runtimeUID(ctx)
		}
		if ctx.VM != nil {
			ctx.VM.ThrowException(&dvm.Object{Class: ctx.VM.ResolveClass("android/content/pm/PackageManager/NameNotFoundException"), Value: nil})
		}
		return 0
	})
	r.RegisterObject("android/content/Context->getFilesDir()Ljava/io/File;", func(ctx *CallContext) *dvm.Object {
		return filesDirObject(ctx)
	})
	r.RegisterObject("android/content/Context->getApplicationInfo()Landroid/content/pm/ApplicationInfo;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("android/content/pm/ApplicationInfo"), Value: nil}
	})
	r.RegisterObject("android/content/Context->getContentResolver()Landroid/content/ContentResolver;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("android/content/ContentResolver"), Value: nil}
	})
	r.RegisterObject("android/content/Context->getPackageName()Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: packageName(ctx)}
	})
	r.RegisterObject("android/content/Context->getPackageResourcePath()Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: apkPath(ctx)}
	})
	r.RegisterObject("android/content/Context->getExternalFilesDir(Ljava/lang/String;)Ljava/io/File;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/io/File"), Value: profile.ExternalFilesDir()}
	})
	r.RegisterObject("android/content/Context->toString()Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		value := "android.content.Context"
		if ctx.Object != nil && ctx.Object.Value != nil {
			value = fmt.Sprint(ctx.Object.Value)
		}
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: value}
	})
	r.RegisterObject("android/content/ContentResolver->acquireContentProviderClient(Ljava/lang/String;)Landroid/content/ContentProviderClient;", func(ctx *CallContext) *dvm.Object {
		return nil
	})
	r.RegisterBoolean("android/content/ContentProviderClient->release()Z", func(ctx *CallContext) bool {
		return true
	})
	r.RegisterVoid("android/content/ContentProviderClient->close()V", func(ctx *CallContext) {})
	r.RegisterObject("android/content/pm/PackageManager->queryIntentServices(Landroid/content/Intent;I)Ljava/util/List;", func(ctx *CallContext) *dvm.Object {
		return &dvm.Object{Class: ctx.VM.ResolveClass("java/util/List"), Value: []any{}}
	})
	r.RegisterObject("android/content/Intent->addCategory(Ljava/lang/String;)Landroid/content/Intent;", func(ctx *CallContext) *dvm.Object {
		return ctx.Object
	})
	r.RegisterObject("android/content/pm/PackageManager->getPackageGids(Ljava/lang/String;)[I", func(ctx *CallContext) *dvm.Object {
		if ctx.VM != nil {
			ctx.VM.ThrowException(&dvm.Object{Class: ctx.VM.ResolveClass("android/content/pm/PackageManager/NameNotFoundException"), Value: nil})
		}
		return nil
	})
	r.RegisterObject("android/content/pm/IPackageManager->getPackageGids(Ljava/lang/String;II)[I", func(ctx *CallContext) *dvm.Object {
		if ctx.VM != nil {
			ctx.VM.ThrowException(&dvm.Object{Class: ctx.VM.ResolveClass("android/content/pm/PackageManager/NameNotFoundException"), Value: nil})
		}
		return nil
	})
	r.RegisterStaticObject("android/provider/Settings$System->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;", func(ctx *CallContext) *dvm.Object {
		key := ctx.Args.GetStringArg(1)
		if key == "android_id" {
			return &dvm.Object{Class: ctx.VM.ResolveClass("java/lang/String"), Value: androidID(ctx)}
		}
		if ctx.VM != nil {
			ctx.VM.ThrowException(&dvm.Object{Class: ctx.VM.ResolveClass("java/lang/IllegalArgumentException"), Value: "unsupported Settings.System key: " + key})
		}
		panic("unsupported JNI environment for " + ctx.Signature + ": unsupported Settings.System key: " + key)
	})
	r.RegisterStaticInt("android/os/Process->myUid()I", func(ctx *CallContext) int32 { return runtimeUID(ctx) })
}

func runtimeUID(ctx *CallContext) int32 {
	if ctx != nil && ctx.State != nil && ctx.State.UID > 0 {
		return ctx.State.UID
	}
	return profile.PackageUID
}

func filesDirObject(ctx *CallContext) *dvm.Object {
	path := profile.FilesDir(packageName(ctx))
	if version(ctx) == "3.5.1" {
		fileClass := ctx.VM.ResolveClass("java/io/File")
		contextClass := ctx.VM.ResolveClass("android/content/Context", fileClass)
		if contextClass.Super == nil {
			contextClass.Super = fileClass
		}
		return &dvm.Object{
			Class: contextClass,
			Value: path,
		}
	}
	contextClass := ctx.VM.ResolveClass("android/content/Context")
	fileClass := ctx.VM.ResolveClass("java/io/File", contextClass)
	if fileClass.Super == nil {
		fileClass.Super = contextClass
	}
	return &dvm.Object{
		Class: fileClass,
		Value: path,
	}
}

func fileAbsolutePath(ctx *CallContext) string {
	path := ""
	if ctx != nil && ctx.Object != nil && ctx.Object.Value != nil {
		path = fmt.Sprint(ctx.Object.Value)
	}
	if strings.HasPrefix(path, "/") {
		return path
	}
	cwd, err := os.Getwd()
	if err != nil || cwd == "" {
		return path
	}
	if path == "" {
		return cwd
	}
	if cwd == "/" {
		return "/" + path
	}
	return cwd + "/" + path
}

func androidID(ctx *CallContext) string {
	return strings.ToLower(androidIDRaw(ctx))
}

func androidIDRaw(ctx *CallContext) string {
	if ctx != nil && ctx.State != nil && ctx.State.AndroidID != "" {
		return ctx.State.AndroidID
	}
	return profile.DefaultSmokeInputProfile().AndroidID
}
