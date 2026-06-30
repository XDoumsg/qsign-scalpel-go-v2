@file:OptIn(ExperimentalSerializationApi::class)

package  org.open.kqunidbg.comm

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonNames

@Serializable
data class SignConfig(
    @SerialName("server") var server: Server,
    @SerialName("key") var key: String,
    @SerialName("unidbg") var unidbg: UnidbgConfig,
    @JsonNames("common_files", "commonFiles") val commonFiles: String,
    @JsonNames("init_version", "initVersion") val initVersion: String,
    @SerialName("protocols") val protocols: List<Protocol>,
    @JsonNames("shareToken", "share_token") val shareToken: Boolean,
    @JsonNames("autoRegister", "auto_register") var autoRegister: Boolean,
) {
    fun getProtocol(version: String) = protocols.find {
        it.version == version
    }
}