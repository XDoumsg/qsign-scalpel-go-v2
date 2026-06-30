package  org.open.kqunidbg.api

import kotlinx.coroutines.runBlocking
import org.open.kqunidbg.CONFIG
import org.open.kqunidbg.comm.EnvData
import org.open.kqunidbg.unidbg.session.Session
import org.open.kqunidbg.unidbg.session.SessionService
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

fun <T> Session.runTask(action: Session.() -> T): T? {
    try {
        if (vm.isInit) {

            return try {
                val future = CompletableFuture.supplyAsync { action() }
                future.get(10, TimeUnit.SECONDS)
            } catch (e: TimeoutException) {
//                destroy()
                null
            } catch (e: Exception) {
                null
            }
        } else {
            return null
        }
    } finally {
        pool.release(this)
    }
}

fun fetchSessionBlocking(uin: Long, androidId: String?, guid: String?, version: String = CONFIG.initVersion): Session {
    return runBlocking {
        fetchSession(uin, androidId, guid, version)
    }
}

suspend fun fetchSession(uin: Long, androidId: String?, guid: String?, version: String = CONFIG.initVersion): Session {
    return if (uin !in SessionService) {
        if (!CONFIG.autoRegister) {
            throw SessionNotFoundError
        }

//        val androidId = fetchOrNull("android_id") ?: fetchOrNull("androidId")
//        val guid = fetchOrNull("guid")

        if (androidId.isNullOrEmpty() || guid.isNullOrEmpty()) {
            throw MissingKeyError
        }
        println("CONFIG.getProtocol(version) = ${CONFIG.getProtocol(version)}")
        val protocol = CONFIG.getProtocol(version) ?: throw InvalidVersionError
        val envData = EnvData(uin, androidId, guid, "", protocol)
        SessionService.register(envData)
        SessionService.getSession(uin, version) ?: throw SessionNotFoundError
    } else {
        SessionService.getSession(uin, version) ?: throw SessionNotFoundError
    }
}