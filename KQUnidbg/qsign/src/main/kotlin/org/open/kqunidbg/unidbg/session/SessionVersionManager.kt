package  org.open.kqunidbg.unidbg.session

import com.github.unidbg.worker.WorkerFactory
import com.github.unidbg.worker.WorkerPool
import com.github.unidbg.worker.WorkerPoolFactory
import org.open.kqunidbg.comm.Protocol
import org.open.kqunidbg.CONFIG
import org.open.kqunidbg.comm.EnvData
import java.util.concurrent.TimeUnit

class SessionVersionManager(
    val protocol: Protocol
) {
    val sessions = mutableMapOf<Long, WorkerPool>()
    var sharedSessions: WorkerPool? = null

    suspend fun register(uin: Long, envData: EnvData) {
        if (!CONFIG.shareToken) {
            val pool = WorkerPoolFactory.create(WorkerFactory { it ->
                Session(envData, it)
            }, 1)
            sessions[uin] = pool
//            pool.init()
        } else {
            if (sharedSessions == null) {
                sharedSessions = WorkerPoolFactory.create({ it ->
                    Session(envData, it)
                }, protocol.count)
//                sharedSessions!!.init()
            }
        }
    }

    fun get(uin: Long): Session? {
        return if (CONFIG.shareToken) {
            sharedSessions?.borrow(60 * 1000L*100000, TimeUnit.MILLISECONDS)
        } else {
            sessions[uin]?.borrow(60 * 1000L, TimeUnit.MILLISECONDS)
        }
    }
}
