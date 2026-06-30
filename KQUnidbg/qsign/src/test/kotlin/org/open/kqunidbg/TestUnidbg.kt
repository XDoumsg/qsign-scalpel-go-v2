package org.open.kqunidbg

import com.github.unidbg.arm.backend.Unicorn2Backend
import com.github.unidbg.linux.android.AndroidResolver
import com.github.unidbg.linux.android.dvm.DvmObject
import com.github.unidbg.linux.android.dvm.StringObject
import org.open.kqunidbg.unidbg.vm.AndroidVM
import org.open.kqunidbg.unidbg.vm.GlobalData
import unicorn.Arm64Const
import kotlin.test.Test


fun main() {
    TestUnidbg().test()
}

class TestUnidbg {
    @Test
    fun test() {
        val vm = TestVM()

        val mainActivity = vm.newInstance("com/doumsg/unidbgtest/MainActivity", unique = true)
        val test =
            mainActivity.callJniMethodObject<StringObject>(
                vm.emulator,
                "test(Ljava/lang/String;)Ljava/lang/String",
                StringObject(vm.vm, "test")
            )
        println("test = ${test.value}")
    }
}


class TestVM() : AndroidVM("org.open.kqunidbg", false, true) {
    val global = GlobalData()

    init {
        val resolver = AndroidResolver(23)
        memory.setLibraryResolver(resolver)
        val findModule = loadLibrary(BASE_PATH.resolve("library/test/libunidbgtest2.so")).module
//        val findModule = memory.findModule("libc.so")

    }

    // 优化点1：使用buildMap更简洁地构建寄存器映射
    val arm64RegMap: Map<String, Int> by lazy {
        buildMap<String, Int> {
            // X0-X30 使用范围表达式
            (0..30).forEach { i ->
                put("x$i", Arm64Const.UC_ARM64_REG_X0 + i)
            }
            // 特殊寄存器
            putAll(
                listOf(
                    "sp" to Arm64Const.UC_ARM64_REG_SP,
                    "pc" to Arm64Const.UC_ARM64_REG_PC
                )
            )
        }
    }

    fun newInstance(name: String, value: Any? = null, unique: Boolean = false): DvmObject<*> {
        if (unique && name in global) {
            return global[name] as DvmObject<*>
        }
        val obj = findClass(name).newObject(value)
        if (unique) {
            global[name] = obj
        }
        return obj
    }
}