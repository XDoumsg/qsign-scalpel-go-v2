@file:Suppress("INVISIBLE_MEMBER", "INVISIBLE_REFERENCE")

package org.open.kqunidbg

import com.tencent.mobileqq.sign.QQSecuritySign
import org.open.kqunidbg.api.fetchSessionBlocking
import org.open.kqunidbg.unidbg.transform.DetectionResult
import java.io.File
import kotlin.test.Test

class DetectionOnceTest {
    @OptIn(ExperimentalStdlibApi::class)
    @Test
    fun signOnce() {
        val version = System.getenv("KQ_VERSION") ?: "9.1.55"
        val qua = System.getenv("KQ_QUA") ?: "V1_AND_SQ_${version}_9218_YYB_D"
        val resultPath = System.getenv("KQ_DETECTION_RESULT") ?: "/tmp/kq-detection-once.txt"
        val session = fetchSessionBlocking(
            10086,
            "fa88ca2833f243c5",
            "123456789123456789123456789123456789",
            version
        )
        session.vm.global["call"] = "sign"
        val sign = QQSecuritySign.getSign(
            session.vm,
            qua,
            "wtlogin.login",
            "0A0B0C0D0E0F".hexToByteArray(),
            10001,
            "1911085102"
        ).value
        val detection = session.vm.global["Detection"] as? DetectionResult
        File(resultPath).writeText(
            buildString {
                appendLine("version=$version")
                appendLine("qua=$qua")
                appendLine("sign=$sign")
                appendLine("checkVal=${detection?.checkVal}")
                appendLine("xorVal=${detection?.xorVal}")
                appendLine("maskVal=${detection?.maskVal}")
                appendLine("bitVal=${detection?.bitVal}")
            }
        )
    }
}
