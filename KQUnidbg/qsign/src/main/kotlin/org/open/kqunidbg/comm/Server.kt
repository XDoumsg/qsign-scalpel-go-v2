package  org.open.kqunidbg.comm

import kotlinx.serialization.Serializable

@Serializable
data class Server(
    var host: String,
    var port: Int
)