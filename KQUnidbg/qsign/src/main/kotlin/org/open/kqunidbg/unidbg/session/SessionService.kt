package  org.open.kqunidbg.unidbg.session

import com.github.unidbg.worker.WorkerPool
import org.open.kqunidbg.api.InvalidVersionError
import org.open.kqunidbg.CONFIG
import org.open.kqunidbg.comm.EnvData

object SessionService {
    private val versions = mutableMapOf<String, SessionVersionManager>()
    private val envDataByUin = mutableMapOf<Long, EnvData>()

    operator fun contains(uin: Long) = envDataByUin.containsKey(uin)

    suspend fun register(envData: EnvData) {
        if (!versions.containsKey(envData.version)) {
            versions[envData.version] = SessionVersionManager(envData.protocol)
        }

        versions[envData.version]!!.register(envData.uin, envData)
        envDataByUin[envData.uin] = envData
    }

    fun getSharedWorkerPool(version: String): WorkerPool? {
        if (CONFIG.shareToken) {
            return versions[version]?.sharedSessions
        }

        return null
    }

    suspend fun getSession(uin: Long, version: String): Session? {
        if (uin !in this) {
            return null
        }

        if (!versions.containsKey(version)) {
            val protocol = CONFIG.getProtocol(version)!!
            versions[version] = SessionVersionManager(protocol)
        }

        return if (CONFIG.shareToken) {
            val envData = envDataByUin[uin]!!
            val protocol = CONFIG.getProtocol(version) ?: throw InvalidVersionError

            if (versions[version]!!.sharedSessions == null) {
                envData.protocol = protocol
                versions[version]!!.register(uin, envData)
            }

            val get = versions[version]?.get(uin)
            get.also {
                val env = it?.vm?.envData
                if (env != null && env.uin != uin) {
                    env.uin = uin
                    env.androidId = envData.androidId
                    env.guid = envData.guid
                    env.qimei36 = envData.qimei36
                    env.protocol = protocol
                }
            }
        } else {
            versions[version]?.get(uin)
        }
    }


    fun close(uin: Long) {
        envDataByUin.remove(uin)

        if (!CONFIG.shareToken) {
            for (version in versions.values) {
                version.sessions.remove(uin)?.close()
            }
        }
    }
}