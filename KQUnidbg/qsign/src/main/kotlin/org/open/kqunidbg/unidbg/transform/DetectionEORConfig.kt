package  org.open.kqunidbg.unidbg.transform

data class DetectionEORConfig(
    val offset: Long,
    val mask1Value: Long,
    val mask2Value: Long,
    val version: String
) {
    companion object {
        val instance = arrayOf(
            DetectionEORConfig(0x9d62a0,
                0x000000000000adc0,
                0x0000ff0000000000,
                "9.1.15")
        )
    }
}