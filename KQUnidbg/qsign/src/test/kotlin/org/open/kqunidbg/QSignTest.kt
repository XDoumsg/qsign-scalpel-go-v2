@file:Suppress("INVISIBLE_MEMBER", "INVISIBLE_REFERENCE")

package org.open.kqunidbg

import com.tencent.mobileqq.sign.QQSecuritySign
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.open.kqunidbg.api.fetchSessionBlocking
import org.open.kqunidbg.api.runTask
import kotlin.test.Test

fun main() {
    QSignTest().test()
}

class QSignTest {
    @OptIn(ExperimentalStdlibApi::class)
    @Test
    fun test() {
        runBlocking {
            while (true) {
                val session = fetchSessionBlocking(
                    10086,
                    "fa88ca2833f243c5",
                    "123456789123456789123456789123456789",
                    "9.1.16"
                )

                println("session = ${session}")
                val sign = session.runTask {
                    session.vm.global["call"] = "sign"
                    QQSecuritySign.getSign(
                        session.vm,
                        "V1_AND_SQ_9.1.35_8032_YYB_D",
                        "wtlogin.login",
                        "0A0B0C0D0E0F".hexToByteArray(),
                        10001,
                        "1911085102"
                    ).value
                }
                val detection = session.vm.global["Detection"]
                println("sign = ${sign}")
                println("detection = ${detection}")
                delay(10000)
            }
        }
    }
}
