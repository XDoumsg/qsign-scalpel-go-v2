package org.open.kqunidbg

import org.open.kqunidbg.comm.SignConfig
import org.open.kqunidbg.ext.GlobalJson
import java.io.File

val BASE_PATH = File("./")
val CONFIG: SignConfig = run {

    val configPath = "config.json"
    val config = File(BASE_PATH, configPath)

    println("config = ${config.absolutePath}")
    if (!config.exists() || !config.isFile) {
        error("The config file is invalid.")
    }
    println("config.readText() = ${config.readText()}")
    GlobalJson.decodeFromString<SignConfig>(config.readText())
}
