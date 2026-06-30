plugins {
    java
    alias(libs.plugins.maven.publish)
}

group = "org.open.kqunidbg"
version = "1.0.0"

publishing {
    publications {

        create("java", MavenPublication::class) {
            this.groupId = group.toString()
            this.version = rootProject.version.toString()
        }
    }
    repositories {
        mavenLocal()
    }
}

dependencies {
    implementation(project(":unidbg:unidbg-api"))
    implementation("net.dongliu:apk-parser:2.6.10")
    implementation(project(":unidbg:unidbg-dynarmic"))
    implementation(project(":unidbg:unidbg-hypervisor"))
    implementation(project(":unidbg:unidbg-kvm"))
    implementation(project(":unidbg:unidbg-unicorn2"))
    implementation("commons-logging:commons-logging:1.3.5")
    implementation("commons-io:commons-io:2.18.0")
    implementation("com.github.zhkl0228:unicorn:1.0.14")
    implementation("com.github.zhkl0228:capstone:3.1.8")
    implementation("com.github.zhkl0228:keystone:0.9.7")
    implementation("com.alibaba:fastjson:2.0.56")
    implementation("commons-codec:commons-codec:1.15")

}
