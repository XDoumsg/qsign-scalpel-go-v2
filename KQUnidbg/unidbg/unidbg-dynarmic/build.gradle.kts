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
    implementation("com.github.zhkl0228:keystone:0.9.7")
    implementation("commons-logging:commons-logging:1.3.5")
    implementation("com.github.zhkl0228:unicorn:1.0.14")
    implementation("com.alibaba:fastjson:2.0.56")

    // 添加其他必要依赖
    implementation("org.apache.commons:commons-lang3:3.12.0")
    implementation("org.slf4j:slf4j-api:1.7.36")
}

tasks.register("buildNative", Exec::class) {
    val osName = System.getProperty("os.name")
    val platform = when {
        osName.contains("Windows", ignoreCase = true) -> "windows"
        osName.contains("Mac", ignoreCase = true) -> "osx"
        else -> "linux"
    }
    val arch = when (System.getProperty("os.arch")) {
        "x86_64", "amd64" -> "x64"
        "aarch64" -> "arm64"
        else -> "unknown"
    }

    val buildDir = layout.buildDirectory.dir("cmake-build/${platform}/${arch}").get().asFile
    val outputDir = layout.buildDirectory.dir("libs/${platform}/${arch}").get().asFile
    val libName = "dynarmic"
    val targetDir = project.file("src/main/resources/natives/${platform}_${arch}")

    doFirst {
        project.mkdir(buildDir)
        project.mkdir(outputDir)
        exec { commandLine("cmake", "--version") }.assertNormalExitValue()
        exec { commandLine("ninja", "--version") }.assertNormalExitValue()
    }

    workingDir(buildDir)

    val cmakeCommand = """
        cmake -G Ninja 
              -DCMAKE_BUILD_TYPE=Release 
              -DOUTPUT_DIR=${outputDir.absolutePath.replace("\\", "/")} 
              -DOUTPUT_NAME=$libName 
              "${File(project.projectDir, "src/main/native/dynarmic").absolutePath}"
        && ninja
    """.trimIndent().replace("\n", " ")

    commandLine(if (platform == "windows") listOf("cmd.exe", "/c", cmakeCommand) else listOf("sh", "-c", cmakeCommand))

    outputs.dir(outputDir)

    doLast {
        val generatedLibDir = outputDir

        if (generatedLibDir.exists() && generatedLibDir.listFiles()?.isNotEmpty() == true) {
            copy {
                from(generatedLibDir)
                into(targetDir)
            }
            println("Successfully copied all files to $targetDir")
        } else {
            throw GradleException("Build failed: no library files generated or directory is empty")
        }
    }

    isIgnoreExitValue = false
}