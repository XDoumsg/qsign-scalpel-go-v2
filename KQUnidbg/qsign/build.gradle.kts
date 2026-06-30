plugins {
    java
    alias(libs.plugins.kotlinJvm)
    alias(libs.plugins.kotlinPluginSerialization)
}

group = "org.open.kqunidbg"
version = "1.0.0"

dependencies {
    implementation(project(":unidbg:unidbg-android"))
    implementation(project(":unidbg:unidbg-api"))
    implementation(project(":unidbg:unidbg-dynarmic"))
    implementation(project(":unidbg:unidbg-hypervisor"))
    implementation(project(":unidbg:unidbg-kvm"))
    implementation(project(":unidbg:unidbg-unicorn2"))
    implementation("com.github.zhkl0228:keystone:0.9.7")

    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.1")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.0")
    implementation("io.ktor:ktor-network:2.3.13")
    implementation("commons-logging:commons-logging:1.3.5")
    implementation("com.github.zhkl0228:capstone:3.1.8")
    implementation("com.github.zhkl0228:unicorn:1.0.14")
    implementation("com.google.protobuf:protobuf-java:4.29.3")
    implementation("com.alibaba:fastjson:2.0.56")
//    implementation("ch.qos.logback:logback-classic:1.5.18")
//    implementation("org.slf4j:slf4j-api:2.0.17")

    testImplementation("org.jetbrains.kotlin:kotlin-test")

}
