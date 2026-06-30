package  org.open.kqunidbg.comm

import kotlinx.serialization.Serializable
import org.open.kqunidbg.comm.Protocol

@Serializable
data class EnvData(
    var uin: Long,
    var androidId: String,
    var guid: String,
    var qimei36: String,
    var protocol: Protocol,
) {
    val qua: String get() = protocol.qua
    val version: String get() = protocol.version
    val code: String get() = protocol.code
    val packageName: String get() = protocol.packageName ?: "com.tencent.mobileqq"
    val appId get() = protocol.appId
}
