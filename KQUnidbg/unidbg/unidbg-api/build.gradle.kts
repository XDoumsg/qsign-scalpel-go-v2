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
    implementation("com.github.zhkl0228:unicorn:1.0.14")
    implementation("com.github.zhkl0228:capstone:3.1.8")
    implementation("com.github.zhkl0228:keystone:0.9.7")
    implementation("commons-codec:commons-codec:1.15")
    implementation("org.apache.commons:commons-collections4:4.4")
    implementation("commons-io:commons-io:2.11.0")
    implementation("commons-logging:commons-logging:1.2")
    implementation("com.alibaba:fastjson:1.2.83")
    implementation("com.github.zhkl0228:demumble:1.0.4")
    implementation("org.scijava:native-lib-loader:2.5.0")
}

java {
    sourceCompatibility = JavaVersion.VERSION_1_8
    targetCompatibility = JavaVersion.VERSION_1_8
}