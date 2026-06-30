rootProject.name = "KQUnidbg"
enableFeaturePreview("TYPESAFE_PROJECT_ACCESSORS")

pluginManagement {
    repositories {
        maven(url = "https://maven.aliyun.com/repository/public")
        gradlePluginPortal()
        google()
        mavenCentral()
        mavenLocal()
    }
}

dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        mavenLocal()
        maven(url = "https://jitpack.io")
        maven(url = "https://maven.pkg.jetbrains.space/public/p/compose/dev")
        maven(url = "https://api.xposed.info/")
        maven(url = "https://s01.oss.sonatype.org/content/repositories/releases/")
        maven(url = "https://europe-maven.pkg.dev/jxbrowser/releases")
    }
}

include(":qsign")
include(":unidbg:unidbg-android")
include(":unidbg:unidbg-api")
include(":unidbg:unidbg-dynarmic")
include(":unidbg:unidbg-hypervisor")
include(":unidbg:unidbg-kvm")
include(":unidbg:unidbg-unicorn2")

findProject(":unidbg:unidbg-android")?.name = "unidbg-android"
findProject(":unidbg:unidbg-api")?.name = "unidbg-api"
findProject(":unidbg:unidbg-dynarmic")?.name = "unidbg-dynarmic"
findProject(":unidbg:unidbg-hypervisor")?.name = "unidbg-hypervisor"
findProject(":unidbg:unidbg-kvm")?.name = "unidbg-kvm"
findProject(":unidbg:unidbg-unicorn2")?.name = "unidbg-unicorn2"
