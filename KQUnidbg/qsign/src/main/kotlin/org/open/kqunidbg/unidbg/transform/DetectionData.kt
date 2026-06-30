package  org.open.kqunidbg.unidbg.transform

import  org.open.kqunidbg.comm.Version

data class DetectionData(
    val detectionVersion: ByteArray,
    val correction: ByteArray,
    val mask: ByteArray,
    val startVersion: Version,
    val endVersion: Version
) {
    companion object {
        private val EMPTY_MASK = byteArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
        private val F_Detection = byteArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00)
        private val B_Detection = byteArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00)

        val instance = arrayOf(
            DetectionData(
                byteArrayOf(0x01, 0x15),
                F_Detection,
                byteArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, 0xff.toByte(), 0x00, 0x00, 0xc0.toByte(), 0xad.toByte(), 0x00),
                Version("9.1.10"),
                Version("9.1.5")
            ),
            
            DetectionData(
                byteArrayOf(0x01, 0x13),
                F_Detection,
                EMPTY_MASK,
                Version("9.1.0"),
                Version("9.1.0")
            ),
            
            DetectionData(
                byteArrayOf(0x01, 0x11),
                B_Detection,
                EMPTY_MASK,
                Version("9.0.95"),
                Version("9.0.95")
            ),
            
            DetectionData(
                byteArrayOf(0x01, 0x10),
                B_Detection,
                EMPTY_MASK,
                Version("9.0.90"),
                Version("9.0.90")
            ),
            
            DetectionData(
                byteArrayOf(0x01, 0x0f),
                B_Detection,
                EMPTY_MASK,
                Version("9.0.56"),
                Version("9.0.85")
            ),
            
            DetectionData(
                byteArrayOf(0x01, 0x0e),
                B_Detection,
                EMPTY_MASK,
                Version("8.9.68"),
                Version("8.9.68")
            ),
            
            DetectionData(
                byteArrayOf(0x01, 0x65),
                B_Detection,
                EMPTY_MASK,
                Version("3.5.8"),
                Version("3.5.8")
            )
        )
    }
}