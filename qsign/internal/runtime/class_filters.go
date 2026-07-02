package runtime

func NotFoundClasses() []string {
	return []string{
		"com/tencent/mobileqq/dt/Dc",
		"com/tencent/mobileqq/dt/Dte",
		"com/tencent/mobileqq/dt/app/Cbaz",
	}
}

func ClassAllowList() []string {
	return []string{
		"oicq/wlogin_sdk/pow/ClientPow",
		"com/tencent/mobileqq/channel/ChannelProxy",
		"com/tencent/mobileqq/channel/ChannelManager",
		"com/tencent/mobileqq/sign/QQSecuritySign",
		"com/tencent/mobileqq/sign/QQSecuritySign$SignResult",
		"com/tencent/mobileqq/fe/utils/DeepSleepDetector",
		"com/tencent/mobileqq/fe/IFEKitLog",
		"com/tencent/mobileqq/dt/Dtn",
		"com/tencent/mobileqq/dt/app/Dtc",
		"com/tencent/mobileqq/dt/model/FEBound",
		"com/tencent/mobileqq/qsec/qsecdandelionsdk/Dandelion",
		"com/tencent/mobileqq/qsec/qsecprotocol/ByteData",
		"com/tencent/secprotocol/ByteData",
		"com/tencent/mobileqq/qsec/qseccodec/SecCipher",
		"com/tencent/mobileqq/qsec/qsecurity/QSec",
		"com/tencent/mobileqq/qsec/qsecurity/QSecConfig",
		"com/tencent/mobileqq/qsec/qsecest/QsecEst",
		"com/tencent/qqprotect/qsec/QSecFramework",
		"dalvik/system/BaseDexClassLoader",
		"android/content/pm/IPackageManager$Stub",
		"android/os/ServiceManager",
		"android/os/IBinder",
		"android/os/Process",
		"android/content/Context",
		"android/content/ContentResolver",
		"android/provider/Settings$System",
		"android/os/Build$VERSION",
		"android/content/pm/ApplicationInfo",
		"java/io/File",
		"java/lang/Integer",
		"java/lang/Object",
		"java/util/ArrayList",
		"java/lang/ClassLoader",
		"java/lang/Thread",
		"java/lang/String",
		"com/tencent/qimei/uin/U",
		"com/tencent/qimei/u/b",
	}
}
