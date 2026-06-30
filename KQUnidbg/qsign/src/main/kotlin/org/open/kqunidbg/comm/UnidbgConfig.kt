package  org.open.kqunidbg.comm

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class UnidbgConfig(
    @SerialName("dynarmic") val dynarmic: Boolean = false,
    @SerialName("unicorn") val unicorn: Boolean = true,
    @SerialName("hypervisor") val hypervisor: Boolean = false,
    @SerialName("debug") val debug: Boolean = true,
)