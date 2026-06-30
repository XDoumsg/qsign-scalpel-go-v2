package  org.open.kqunidbg.comm

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class Protocol(
    @SerialName("enable") val enable: Boolean,
    @SerialName("path") val path: String,
    @SerialName("count") var count: Int,
    @SerialName("qua") val qua: String,
    @SerialName("version") val version: String,
    @SerialName("code") val code: String,
    @SerialName("package_name") val packageName: String? = null,
    @SerialName("appid") val appId: Int
)