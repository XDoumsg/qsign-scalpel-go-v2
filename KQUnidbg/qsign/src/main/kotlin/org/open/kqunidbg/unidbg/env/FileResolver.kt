package  org.open.kqunidbg.unidbg.env

import com.github.unidbg.Emulator
import com.github.unidbg.file.FileResult
import com.github.unidbg.file.linux.AndroidFileIO
import com.github.unidbg.linux.android.AndroidResolver
import com.github.unidbg.linux.file.ByteArrayFileIO
import com.github.unidbg.linux.file.DirectoryFileIO
import com.github.unidbg.linux.file.NullFileIO
import com.github.unidbg.linux.file.SimpleFileIO
import com.github.unidbg.unix.UnixEmulator
import org.open.kqunidbg.BASE_PATH
import org.open.kqunidbg.CONFIG
import org.open.kqunidbg.ext.hex2ByteArray
import org.open.kqunidbg.unidbg.env.files.*
import org.open.kqunidbg.unidbg.vm.QSecVM
import java.io.File
import java.util.*
import java.util.logging.Logger

class FileResolver(
    sdk: Int,
    val vm: QSecVM
) : AndroidResolver(sdk) {
    private val tmpFilePath = vm.coreLibPath.also {
        println("it = ${it}")
    }
    private val commonFilePath = File(BASE_PATH, CONFIG.commonFiles)
    private val uuid = UUID.randomUUID()

    init {
        for (s in arrayOf("stdin", "stdout", "stderr")) {
            tmpFilePath.resolve(s).also {
                if (it.exists()) it.delete()
            }
        }
    }

    override fun resolve(emulator: Emulator<AndroidFileIO>, path: String, oflags: Int): FileResult<AndroidFileIO>? {
        val result = super.resolve(emulator, path, oflags)
        if (result == null || !result.isSuccess) {
            return this.resolve(emulator, path, oflags, result)
        }
        return result
    }

    private fun resolve(
        emulator: Emulator<AndroidFileIO>,
        path: String,
        oflags: Int,
        def: FileResult<AndroidFileIO>?
    ): FileResult<AndroidFileIO>? {
        when {
            path == "stdin" || path == "stdout" || path == "stderr" -> {
                return FileResult.success(NullFileIO(path))
            }

            path == "/data/data/com.tencent.tim/lib/libwtecdh.so" -> {
                return FileResult.failed(UnixEmulator.ENOENT)
            }

            path == "/proc/sys/kernel/random/boot_id" -> {
                return FileResult.success(ByteArrayFileIO(oflags, path, uuid.toString().toByteArray()))
            }

            path == "/proc/self/status" -> {
                return FileResult.success(ByteArrayFileIO(oflags, path, fetchStatus(emulator.pid).toByteArray()))
            }

            path == "/proc/self/attr/prev" -> {
                return FileResult.success(
                    ByteArrayFileIO(
                        oflags,
                        path,
                        "u:r:untrusted_app_30:s0:c15,c257,c512,c768".toByteArray()
                    )
                )
            }

            path == "/proc/stat" -> {
                return FileResult.success(ByteArrayFileIO(oflags, path, fetchStat()))
            }

            path == "/proc/meminfo" -> {
                return FileResult.success(ByteArrayFileIO(oflags, path, fetchMemInfo()))
            }

            path == "/proc/cpuinfo" -> {
                return FileResult.success(ByteArrayFileIO(oflags, path, fetchCpuInfo()))
            }

            path == "/dev/__properties__" -> {
                return FileResult.success(
                    DirectoryFileIO(
                        oflags, path,
                        DirectoryFileIO.DirectoryEntry(true, "properties_serial"),
                    )
                )
            }

            "/proc/self/maps" == path -> {
                return FileResult.success(ByteArrayFileIO(oflags, path, fetchMaps()))
            }

            path == "/system/lib" -> {
                return FileResult.success(
                    DirectoryFileIO(
                        oflags, path,
                        DirectoryFileIO.DirectoryEntry(true, "libhwui.so"),
                    )
                )
            }
            //13:00001000
            path == "/data/data/${vm.envData.packageName}" -> {
                return FileResult.success(
                    DirectoryFileIO(
                        oflags, path,
                        DirectoryFileIO.DirectoryEntry(false, "files"),
                        DirectoryFileIO.DirectoryEntry(false, "shared_prefs"),
                        DirectoryFileIO.DirectoryEntry(false, "cache"),
                        DirectoryFileIO.DirectoryEntry(false, "code_cache"),
                    )
                )
            }

            path == "/dev/urandom" || path == "/data/local/su" || path == "/data/local/bin/su" || path == "/data/local/xbin/su" || path == "/sbin/su" || path == "/su/bin/su" || path == "/system/bin/su" || path == "/system/bin/.ext/su" || path == "/system/bin/failsafe/su" || path == "/system/sd/xbin/su" || path == "/system/usr/we-need-root/su" || path == "/system/xbin/su" || path == "/cache/su" || path == "/data/su" || path == "/dev/su" || path.contains(
                "busybox"
            ) || path.contains("magisk") -> {
                return FileResult.failed(UnixEmulator.ENOENT)
            }

            path == "/dev/pmsg0" -> {
                return FileResult.success(NullFileIO(path))
            }

            path == "/sdcard/Android/" -> {
                return FileResult.success(
                    DirectoryFileIO(
                        oflags, path,
                        DirectoryFileIO.DirectoryEntry(false, "data"),
                        DirectoryFileIO.DirectoryEntry(false, "obb"),
                    )
                )
            }

            path == "/system/lib64/libhoudini.so" || path == "/system/lib/libhoudini.so" -> {
                return FileResult.failed(UnixEmulator.ENOENT)
            }
            //13:00001000
            path == "/proc/self/cmdline" || path == "/proc/${emulator.pid}/cmdline" || path == "/proc/stat/cmdline" -> {
                return if (vm.envData.packageName == "com.tencent.tim") {
                    FileResult.success(ByteArrayFileIO(oflags, path, vm.envData.packageName.toByteArray()))
                } else {
                    FileResult.success(ByteArrayFileIO(oflags, path, "${vm.envData.packageName}:MSF".toByteArray()))
                }
            }
            //13:00001000
            path == "/data/data" -> {
                return FileResult.failed(UnixEmulator.EACCES)
            }

            path.contains("star_est.xml") -> {
                return FileResult.success(
                    ByteArrayFileIO(
                        oflags, path, """
                <?xml version='1.0' encoding='utf-8' standalone='yes' ?>
                <map>
                    <string name="id">NS23gm77vjYiyYK554L4aY0SYG5Xgjje</string>
                </map>
                """.trimIndent().toByteArray()
                    )
                )
            }

            path == "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq" -> {
                return FileResult.success(ByteArrayFileIO(oflags, path, "1804800".toByteArray()))
            }

            path == "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_min_freq" -> {
                return FileResult.success(ByteArrayFileIO(oflags, path, "300000".toByteArray()))
            }

            path == "/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq" -> {
                return FileResult.success(ByteArrayFileIO(oflags, path, "1670400".toByteArray()))
            }

            path == "/sys/devices/soc0/serial_number" -> {
                return FileResult.success(ByteArrayFileIO(oflags, path, "0x0000043be8571339".toByteArray()))
            }

            path == "/proc" -> {
                return FileResult.success(
                    DirectoryFileIO(
                        oflags, path,
                        DirectoryFileIO.DirectoryEntry(false, emulator.pid.toString()),
                    )
                )
            }
            //13:00000001 位检测
            path == "/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/${vm.envData.packageName}-xJKJPVp9lorkCgR_w5zhyA==/base.apk" -> {
                val f = commonFilePath.resolve("dummy.apk")

                return if (f.exists()) {
                    FileResult.success(SimpleFileIO(oflags, commonFilePath.resolve("dummy.apk").also {
                        if (!it.exists()) it.createNewFile()
                    }, path))
                } else {
                    FileResult.failed(UnixEmulator.ENOENT)
                }
            }
            //13:00001000
            path == "/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/${vm.envData.packageName}-xJKJPVp9lorkCgR_w5zhyA==/lib/arm64" -> {
                val arm64Files = getLibsFile()
                val entries = arm64Files.map { DirectoryFileIO.DirectoryEntry(true, it) }.toTypedArray()

                val directoryFileIO = DirectoryFileIO(oflags, path, *entries)
                return FileResult.success(directoryFileIO)
            }
            //13:01000000
            path == "/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/${vm.envData.packageName}-xJKJPVp9lorkCgR_w5zhyA==/lib/arm64/libfekit.so" -> {
                return FileResult.success(SimpleFileIO(oflags, tmpFilePath.resolve("libfekit.so"), path))
            }

            path == "/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/${vm.envData.packageName}-xJKJPVp9lorkCgR_w5zhyA==/lib/arm64/libwtecdh.so" -> {
                val file = tmpFilePath.resolve("libwtecdh.so")
                return if (file.exists()) {
                    FileResult.success(SimpleFileIO(oflags, file, path))
                } else {
                    FileResult.success(
                        ByteArrayFileIO(
                            oflags,
                            path,
                            byteArrayOf(0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00)
                        )
                    )
                }
            }

            path == "/system/lib/libc.so" -> {
                val file = commonFilePath.resolve("libc.so")
                return if (file.exists()) {
                    FileResult.success(SimpleFileIO(oflags, file, path))
                } else {
                    FileResult.success(
                        ByteArrayFileIO(
                            oflags,
                            path,
                            byteArrayOf(0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00)
                        )
                    )
                }
            }

            path == "/system/bin/sh" -> {
                val file = commonFilePath.resolve("sh")
                return if (file.exists()) {
                    FileResult.success(SimpleFileIO(oflags, file, path))
                } else {
                    FileResult.success(
                        ByteArrayFileIO(
                            oflags,
                            path,
                            byteArrayOf(0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00)
                        )
                    )
                }
            }

            path == "/system/bin/ls" -> {
                val file = commonFilePath.resolve("ls")
                return if (file.exists()) {
                    FileResult.success(SimpleFileIO(oflags, file, path))
                } else {
                    FileResult.success(
                        ByteArrayFileIO(
                            oflags,
                            path,
                            byteArrayOf(0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00)
                        )
                    )
                }
            }

            path == "v" -> {
                return FileResult.failed(UnixEmulator.ENOENT)
            }

            path.startsWith("/data/user/") -> {
                return if (path != "/data/user/0" && path != "/data/user/999") {
                    FileResult.failed(UnixEmulator.ENOENT)
                } else {
                    FileResult.failed(UnixEmulator.EACCES)
                }
            }

            path.contains("system_android_l2") || path.contains("android_lq") -> {
                return FileResult.success(
                    ByteArrayFileIO(
                        oflags,
                        path,
                        "619F9042CA821CF91DFAF172D464FFC7A6CB8E024CC053F7438429FA38E86854471D6B0A9DE4C39BF02DC18C0CC54A715C9210E8A32B284366849CBB7F88C634AA".hex2ByteArray()
                    )
                )
            }

            else -> {
                Logger.getLogger("FileResolver").warning("Couldn't find file: $path")
                return def
            }
        }
    }
}