package  org.open.kqunidbg.unidbg.transform

import  org.open.kqunidbg.comm.Version
import  org.open.kqunidbg.ext.indexOf
import  org.open.kqunidbg.ext.toBitString
import  org.open.kqunidbg.ext.toHexString
import kotlin.experimental.xor

object DetectionHandler {
    fun getDetectionData(transform: ByteArray, version: Version): DetectionResult? {
        for (ver in DetectionData.instance) {
            if (ver.startVersion >= version && ver.endVersion <= version) {
                val index = transform.indexOf(ver.detectionVersion)
                if (index != -1) {
                    val checkVal = transform.copyOfRange(index + 3, index + 3 + ver.correction.size) // skip the first byte for xor
                    val xorVal = checkVal.clone()
                    for (i in xorVal.indices) {
                        xorVal[i] = xorVal[i] xor transform[index + 2]
                    }
                    
                    val maskVal = xorVal.clone()
                    for (i in maskVal.indices) {
                        maskVal[i] = maskVal[i] xor ver.mask[i]
                    }
                    
                    return DetectionResult(
                        checkVal.toHexString(),
                        xorVal.toHexString(),
                        maskVal.toHexString(),
                        maskVal.toBitString()
                    )
                }
            }
        }
        
        return null
    }
}