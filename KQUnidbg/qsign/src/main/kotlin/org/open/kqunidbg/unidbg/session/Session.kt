package  org.open.kqunidbg.unidbg.session

import com.github.unidbg.worker.Worker
import com.github.unidbg.worker.WorkerPool
import com.tencent.mobileqq.channel.SsoPacket
import com.tencent.mobileqq.fe.FEKit
import kotlinx.coroutines.sync.Mutex
import org.open.kqunidbg.BASE_PATH
import org.open.kqunidbg.CONFIG
import org.open.kqunidbg.comm.EnvData
import org.open.kqunidbg.exchange.PacketHandler
import org.open.kqunidbg.unidbg.vm.QSecVM
import java.io.File

class Session(
    val envData: EnvData,
    val pool: WorkerPool
) : Worker(pool) {
    internal val vm: QSecVM =
        QSecVM(File(BASE_PATH, envData.protocol.path), envData, CONFIG.unidbg.dynarmic, CONFIG.unidbg.unicorn)
    val packetHandler = PacketHandler()

    init {
        vm.global["PACKET"] = arrayListOf<SsoPacket>()
        vm.global["mutex"] = Mutex(true)
        vm.global["qimei36"] = envData.qimei36.lowercase()
        vm.global["guid"] = envData.guid.lowercase()
        vm.init()
        FEKit.init(vm, envData.uin.toString())
    }

    override fun destroy() {
        vm.destroy()
    }
}