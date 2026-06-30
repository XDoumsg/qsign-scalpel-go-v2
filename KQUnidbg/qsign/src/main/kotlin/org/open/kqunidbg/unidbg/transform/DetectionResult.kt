package  org.open.kqunidbg.unidbg.transform

import  org.open.kqunidbg.ext.toBitString
import  org.open.kqunidbg.ext.toHexString

data class DetectionResult(
    val checkVal: String,
    val xorVal: String,
    val maskVal: String,
    val bitVal: String
) {
    override fun toString(): String {
        val sb = StringBuilder()
        
        sb.appendLine("checkVal: $checkVal")
        sb.appendLine("xorVal: $xorVal")
        sb.appendLine("maskVal: $maskVal")
        sb.appendLine("bitVal: $maskVal")

        return sb.toString()
    }
}
