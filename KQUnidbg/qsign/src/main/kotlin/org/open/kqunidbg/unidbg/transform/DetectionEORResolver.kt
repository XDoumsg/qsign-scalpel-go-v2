package  org.open.kqunidbg.unidbg.transform

import com.github.unidbg.Emulator
import com.github.unidbg.debugger.BreakPointCallback
import org.open.kqunidbg.unidbg.transform.DetectionEORConfig
import  org.open.kqunidbg.unidbg.vm.QSecVM

class DetectionEORResolver(vm: QSecVM) {
    private lateinit var config: DetectionEORConfig

    private var detection1: Long? = null
    private var detection2: Long? = null

    init {
        DetectionEORConfig.instance.forEach {
            it.takeIf { it.version == vm.envData.version }?.let { config ->
                this.config = config
                vm.emulator.attach().addBreakPoint(vm.dalvikModule.module.base + config.offset, getEORCallback())
            }
        }

        if (!::config.isInitialized) {
            println("No EOR config found for version ${vm.envData.version}, DetectionEORResolver will not be initialized.")
        }
    }

    private fun getEORCallback(): BreakPointCallback = BreakPointCallback { emulator: Emulator<*>, address: Long ->
        val insn = emulator.disassemble(address, 8, 1)[0]
        val opInfo = insn.operands as capstone.jni.arm64.OpInfo
        val a = emulator.backend.reg_read(insn.mapToUnicornReg(opInfo.operands[1].value.reg)).toLong()
        val b = emulator.backend.reg_read(insn.mapToUnicornReg(opInfo.operands[2].value.reg)).toLong()
        if (a == config.mask1Value) {
            detection1 = b
            System.out.printf(
                "Detection1: ( %s ) [p1 = 0x%016x ,p2 = 0x%016x, result = 0x%016x]%n", insn, a, b, detection1
            )
        }
        if (a == config.mask2Value) {
            detection2 = b
            System.out.printf(
                "Detection2: ( %s ) [p1 = 0x%016x ,p2 = 0x%016x, result = 0x%016x]%n", insn, a, b, detection2
            )
        }
        true
    }

    override fun toString(): String = "${detection1?.toString(16) ?: ""}${detection2?.toString(16) ?: ""}"
}