package  org.open.kqunidbg.unidbg.vm

import capstone.api.DisassemblerFactory
import capstone.api.Instruction
import com.github.unidbg.Emulator
import com.github.unidbg.arm.Arm64Hook
import com.github.unidbg.arm.HookStatus
import com.github.unidbg.arm.backend.Backend
import com.github.unidbg.arm.backend.UnHook
import com.github.unidbg.arm.backend.Unicorn2Backend
import com.github.unidbg.arm.backend.WriteHook
import com.github.unidbg.arm.context.RegisterContext
import com.github.unidbg.linux.LinuxModule
import com.github.unidbg.linux.android.dvm.DalvikModule
import com.github.unidbg.linux.android.dvm.DvmObject
import com.github.unidbg.pointer.UnidbgPointer
import com.tencent.mobileqq.dt.model.FEBound
import keystone.Keystone
import keystone.KeystoneArchitecture
import keystone.KeystoneMode
import org.open.kqunidbg.comm.EnvData
import org.open.kqunidbg.ext.sub
import org.open.kqunidbg.ext.toHexString
import org.open.kqunidbg.ext.xor
import org.open.kqunidbg.unidbg.env.FileResolver
import org.open.kqunidbg.unidbg.env.QSecJni
import org.open.kqunidbg.unidbg.transform.DetectionResult
import unicorn.Arm64Const
import unicorn.UnicornConst
import java.io.File
import java.io.FileWriter
import java.io.IOException
import javax.security.auth.Destroyable
import kotlin.experimental.and
import kotlin.system.exitProcess


@OptIn(ExperimentalStdlibApi::class)
class QSecVM(
    val coreLibPath: File,
    val envData: EnvData,
    dynarmic: Boolean,
    unicorn: Boolean,
) : Destroyable, AndroidVM(envData.packageName, dynarmic, unicorn) {
    private var destroy: Boolean = false
    var isInit: Boolean = false
    internal val global = GlobalData()
    internal lateinit var dalvikModule: DalvikModule
    var cn: Int = 0

    init {
        runCatching {
            val resolver = FileResolver(23, this@QSecVM)
            memory.setLibraryResolver(resolver)
            memory.addHookListener { svcMemory, libraryName, symbolName, old ->

                return@addHookListener when (symbolName) {
                    "memcmp" -> svcMemory.registerSvc(object : Arm64Hook() {
                        override fun hook(emulator: Emulator<*>): HookStatus {
                            val context = emulator.getContext<RegisterContext>()
                            try {
                                val arg1 = context.getLongArg(0)
                                val arg2 = context.getLongArg(1)

                                if (arg1 > 0x100000000 || arg2 > 0x100000000) {
                                    return HookStatus.LR(emulator, -1)
                                }
                            } catch (ignored: Exception) {
                            }
                            return HookStatus.RET(emulator, old)
                        }
                    }).peer

                    "dlopen" -> svcMemory.registerSvc(object : Arm64Hook() {
                        override fun hook(emulator: Emulator<*>): HookStatus {
                            val context = emulator.getContext<RegisterContext>()
                            val filename = context.getPointerArg(0).getString(0)
                            val mode = context.getIntArg(1)
                            return if (filename == "libfekit.so") HookStatus.LR(emulator, -1) else HookStatus.RET(
                                emulator, old
                            )
                        }
                    }).peer


                    "strlen" -> svcMemory.registerSvc(object : Arm64Hook() {
                        override fun hook(emulator: Emulator<*>): HookStatus {
                            val context = emulator.getContext<RegisterContext>()
                            val pointerArg = context.getPointerArg(0)
                            val memoryMap = pointerArg.memoryMap
                            if (memoryMap == null) {
                                if (pointerArg.peer in 0x20000000L..0x30000000L) {
                                    return HookStatus.LR(emulator, -1)
                                }
                            }
                            return HookStatus.RET(
                                emulator, old
                            )
                        }
                    }).peer

                    /*
                                        "nanosleep" -> svcMemory.registerSvc(object : Arm64Hook() {
                                            override fun hook(emulator: Emulator<*>): HookStatus {
                                                val context = emulator.getContext<RegisterContext>()

                                                // 获取参数
                                                val reqPtr = context.getPointerArg(0) // 第一个参数: const struct timespec *req
                                                val remPtr = context.getPointerArg(1) // 第二个参数: struct timespec *rem

                                                // 解析 timespec 结构体 (64位系统)
                                                val tv_sec = reqPtr.getLong(0)  // 秒数
                                                val tv_nsec = reqPtr.getLong(8) // 纳秒数 (0-999999999)

                                                // 转换总休眠时间（单位：秒）
                                                val totalSleep = tv_sec + tv_nsec / 1e9

                                                println("nanosleep args:")
                                                println("reqPtr = 0x${reqPtr.peer.toString(16)}")
                                                println("tv_sec = $tv_sec s")
                                                println("tv_nsec = $tv_nsec ns")
                                                println("Total sleep time: ${totalSleep}s")

                                                if (tv_sec == 69L) {
                                                    return HookStatus.LR(emulator, context.lr)
                                                }

                                                // 如果需要模拟立即返回
                                                // context.setXReturn(0) // 返回 0 表示成功
                                                // return HookStatus.LR(emulator, context.pointer)

                                                // 或者调用原始函数
                                                return HookStatus.RET(emulator, old)
                                            }
                                        }).peer
                    */


                    "write" -> svcMemory.registerSvc(object : Arm64Hook() {
                        override fun hook(p0: Emulator<*>?): HookStatus {
                            val context = emulator.getContext<RegisterContext>()
                            val fd = context.getIntArg(0)
                            if (emulator.syscallHandler.getFileIO(fd)::class.java.simpleName == "PipedWriteFileIO") {
                                return HookStatus.LR(emulator, -1)
                            }
                            return HookStatus.RET(emulator, old)
                        }
                    }).peer

                    "memcpy" -> svcMemory.registerSvc(object : Arm64Hook() {
                        override fun hook(p0: Emulator<*>?): HookStatus {
                            kotlin.run {
                                val ctx = emulator.getContext<RegisterContext>()
                                try {
                                    val dest = ctx.getPointerArg(0)
                                    val src = ctx.getPointerArg(1)
                                    val copySize = ctx.getIntArg(2)
                                    val data = src.getByteArray(0L, copySize)
                                    if (data.size == 64) {
                                        val features = data.sub(data.size - 3, 3)

                                        if (features.contentEquals(byteArrayOf(0x0a, 0x21, 0x3c))) {

                                            val checkValIndex = (data[0].toUByte().toInt() ushr 4) + 4 + 1
                                            val length = 14
                                            val interval = data.xor(data[0] and 0x0f)

                                            val bytes = interval.copyOfRange(checkValIndex, checkValIndex + length)
                                            val mask = bytes.copyOf()
//                                            mask[7] = mask[7].inv()
                                            System.getenv("KQ_MEMCPY_TRACE")?.takeIf { it.isNotBlank() }?.let { tracePath ->
                                                FileWriter(tracePath, true).use { writer ->
                                                    val lr = emulator.backend.reg_read(Arm64Const.UC_ARM64_REG_LR).toLong()
                                                    writer.appendLine(
                                                        """{"event":"memcpy","dest":"${dest}","src":"${src}","size":$copySize,"lr":"0x${lr.toString(16)}","checkValIndex":$checkValIndex,"data":"${data.toHexString()}","interval":"${interval.toHexString()}","bytes":"${bytes.toHexString()}","mask":"${mask.toHexString()}"}"""
                                                    )
                                                }
                                            }
                                            global["Detection"] = DetectionResult(
                                                data.toHexString(),
                                                interval.toHexString(),
                                                mask.toHexString(),
                                                bytes.toHexString()
                                            )
                                        }
                                    }
                                } catch (ignored: Exception) {
                                    ignored.printStackTrace()
                                }
                            }

                            val x0 = emulator.backend.reg_read(Arm64Const.UC_ARM64_REG_X0).toLong()
                            val x1 = emulator.backend.reg_read(Arm64Const.UC_ARM64_REG_X1).toLong()
                            val x2 = emulator.backend.reg_read(Arm64Const.UC_ARM64_REG_X2).toLong()
                            val memoryMap = UnidbgPointer.pointer(emulator, x0).memoryMap

                            if (memoryMap != null && (memoryMap.prot and UnicornConst.UC_PROT_EXEC) > 0) {
//                                8:11110111
                                try {
                                    val disassembler = DisassemblerFactory.createArm64Disassembler()
                                    val p = UnidbgPointer.pointer(emulator, x1)
                                    val data = ByteArray(x2.toInt())
                                    p.read(0, data, 0, data.size)

                                    val instructions: Array<Instruction> = disassembler.disasm(data, 0)
                                    for (i in instructions.indices) {
                                        val ins: Instruction = instructions[i]
                                        if (ins.mnemonic.equals("strb")) {
                                            val nop = byteArrayOf(0x1F, 0x20, 0x03, 0xD5.toByte())
                                            p.write(0x4L * i, nop, 0, 4)
                                        }
                                    }
                                } catch (e: IOException) {
                                    throw RuntimeException(e)
                                }
                            }
                            return HookStatus.RET(emulator, old)
                        }
                    }).peer

                    else -> 0
                }
            }

            emulator.syscallHandler.addIOResolver(resolver)
            vm.setJni(QSecJni(envData, this, global))

            if (envData.packageName == "com.tencent.mobileqq" || envData.packageName == "com.tencent.tim") {
                println("QSign-Unidbg 白名单模式")
                arrayOf(
                    "oicq/wlogin_sdk/pow/ClientPow",

                    "com/tencent/mobileqq/channel/ChannelProxy",
                    "com/tencent/mobileqq/channel/ChannelManager",
                    "com/tencent/mobileqq/sign/QQSecuritySign",
                    "com/tencent/mobileqq/sign/QQSecuritySign\$SignResult",
                    "com/tencent/mobileqq/fe/utils/DeepSleepDetector",
                    "com/tencent/mobileqq/fe/IFEKitLog",
                    "com/tencent/mobileqq/dt/Dtn",
                    "com/tencent/mobileqq/dt/app/Dtc",
                    "com/tencent/mobileqq/dt/model/FEBound",
                    "com/tencent/mobileqq/qsec/qsecdandelionsdk/Dandelion",
                    "com/tencent/mobileqq/qsec/qsecprotocol/ByteData",
                    "com/tencent/mobileqq/qsec/qseccodec/SecCipher",
                    "com/tencent/mobileqq/qsec/qsecurity/QSec",
                    "com/tencent/mobileqq/qsec/qsecurity/QSecConfig",
                    "com/tencent/mobileqq/qsec/qsecest/QsecEst",
                    "com/tencent/qqprotect/qsec/QSecFramework",

                    "dalvik/system/BaseDexClassLoader",
                    "android/content/pm/IPackageManager\$Stub",
                    "android/os/ServiceManager",
                    "android/os/IBinder",
                    "android/os/Process",
                    "android/content/Context",
                    "android/content/ContentResolver",
                    "android/provider/Settings\$System",
                    "android/os/Build\$VERSION",
                    "android/content/pm/ApplicationInfo",

                    "java/io/File",
                    "java/lang/Integer",
                    "java/lang/Object",
                    "java/util/ArrayList",
                    "java/lang/ClassLoader",
                    "java/lang/Thread",
                    "java/lang/String",

                    // qimei related logic
                    "com/tencent/qimei/uin/U",
                    "com/tencent/qimei/u/b"
                ).forEach {
                    vm.addFilterFoundClass(it)
                }
            } else {
                vm.addNotFoundClass("com/tencent/mobileqq/dt/Dc")
                vm.addNotFoundClass("com/tencent/mobileqq/dt/Dte")
            }
        }.onFailure {
            it.printStackTrace()
        }
    }

    fun init() {
        if (isInit) return
        runCatching {
            global["FEBound"] = FEBound(coreLibPath.path)
            println("coreLibPath = ${coreLibPath.absolutePath}")
            coreLibPath.resolve("libpoxy.so").let {
                if (it.exists()) {
                    loadLibrary(it)
                }
            }
            dalvikModule = loadLibrary(coreLibPath.resolve("libfekit.so"))
            this.isInit = true

            (dalvikModule.module as LinuxModule).also {
                it.referencePath =
                    "/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/${envData.packageName}-xJKJPVp9lorkCgR_w5zhyA==/lib/arm64/libfekit.so"
            }
            val libcModule = memory.findModule("libc.so")
            val fekitModule = dalvikModule.module

            println("fekitModule = ${fekitModule}")

        }.onFailure {
            it.printStackTrace()
            exitProcess(1)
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

    override fun isDestroyed(): Boolean = destroy

    override fun destroy() {
        if (isDestroyed) return
        this.destroy = true
        this.close()
    }
}
