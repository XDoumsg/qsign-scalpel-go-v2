@file:Suppress("INVISIBLE_MEMBER", "INVISIBLE_REFERENCE")

package org.open.kqunidbg

import com.tencent.mobileqq.sign.QQSecuritySign
import org.open.kqunidbg.api.fetchSessionBlocking
import java.io.File
import java.io.PrintStream
import kotlin.test.Test

class TraceOnceTest {
    @OptIn(ExperimentalStdlibApi::class)
    @Test
    fun traceSignOnce() {
        val tracePath = System.getenv("KQ_TRACE_CODE") ?: "/tmp/kqunidbg-code-trace.txt"
        val resultPath = System.getenv("KQ_TRACE_RESULT") ?: "/tmp/kqunidbg-trace-result.txt"
        fun parseLongEnv(name: String): Long? {
            val text = System.getenv(name)?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            return if (text.startsWith("0x", ignoreCase = true)) {
                text.substring(2).toLong(16)
            } else {
                text.toLong()
            }
        }
        val version = System.getenv("KQ_VERSION") ?: "9.1.16"
        val qua = System.getenv("KQ_QUA") ?: "V1_AND_SQ_${version}_8032_YYB_D"
        val session = fetchSessionBlocking(
            10086,
            "fa88ca2833f243c5",
            "123456789123456789123456789123456789",
            version
        )
        val module = session.vm.dalvikModule.module
        val begin = parseLongEnv("KQ_TRACE_BEGIN")
            ?: (module.base + (parseLongEnv("KQ_TRACE_OFFSET_BEGIN") ?: 0L))
        val end = parseLongEnv("KQ_TRACE_END")
            ?: (module.base + (parseLongEnv("KQ_TRACE_OFFSET_END") ?: module.size.toLong()))
        val trace = session.vm.emulator.traceCode(begin, end)
        trace.setRedirect(PrintStream(File(tracePath)))
        try {
            session.vm.global["call"] = "sign"
            val sign = QQSecuritySign.getSign(
                session.vm,
                qua,
                "wtlogin.login",
                "0A0B0C0D0E0F".hexToByteArray(),
                10001,
                "1911085102"
            ).value
            File(resultPath).writeText(
                buildString {
                    appendLine("module=${module.name} base=0x${module.base.toString(16)} size=0x${module.size.toString(16)}")
                    appendLine("trace=[0x${begin.toString(16)},0x${end.toString(16)})")
                    appendLine("sign=$sign")
                    appendLine("detection=${session.vm.global["Detection"]}")
                }
            )
        } finally {
            trace.stopTrace()
        }
    }
}
