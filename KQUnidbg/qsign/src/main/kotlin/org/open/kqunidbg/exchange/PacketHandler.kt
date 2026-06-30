package org.open.kqunidbg.exchange


import com.tencent.mobileqq.sign.QQSecuritySign
import io.ktor.network.selector.*
import io.ktor.network.sockets.*
import io.ktor.utils.io.*
import io.ktor.utils.io.core.*
import kotlinx.coroutines.*
import org.open.kqunidbg.exchange.SsoResponse
import org.open.kqunidbg.ext.*
import org.open.kqunidbg.unidbg.vm.QSecVM
import org.open.kqunidbg.utils.TEA
import org.open.kqunidbg.utils.proto.protobufOf
import org.slf4j.LoggerFactory
import java.util.concurrent.ConcurrentHashMap
import java.util.zip.GZIPInputStream
import kotlin.random.Random

class PacketHandler {
    private var sequence = Random.nextInt(0x10000, 0x20000)
    private val host = "msfwifi.3g.qq.com"
    private val port = 8080

    private val selectorManager = ActorSelectorManager(Dispatchers.IO)
    private val socket = aSocket(selectorManager).tcp()
    private lateinit var input: ByteReadChannel
    private lateinit var output: ByteWriteChannel
    private lateinit var connection: Socket
    private val pending: ConcurrentHashMap<Int, CompletableDeferred<SsoResponse>> = ConcurrentHashMap()
    private val logger = LoggerFactory.getLogger(PacketHandler::class.java)
    private var connected = false
    private var receiveJob: Job? = null

    private val headLength = 4

    suspend fun connect() {

        if (connected) return

        connection = socket.connect(host, port)
        input = connection.openReadChannel()
        output = connection.openWriteChannel(autoFlush = true)
        logger.info("Connected to $host:$port")
        connected = true
        receiveJob = CoroutineScope(Dispatchers.IO).launch {
            handleReceive()
        }

    }

    suspend fun disconnect() {
        if (connected) {
            withContext(Dispatchers.IO) {
                connection.close()
                receiveJob?.cancel()
            }

            output.close()
            connected = false
            logger.info("Disconnected from $host:$port")
        }
    }

    suspend fun sendPacket(vm: QSecVM, command: String, payload: ByteArray): SsoResponse {
        val seq = sequence++
        val sso = buildSso(vm, command, payload, seq)
        val service = buildService(sso)

        val response = CompletableDeferred<SsoResponse>()
        pending[seq] = response
        output.writeFully(service)
        logger.debug("Sent packet '$command' with sequence $seq")

        return response.await()
    }

    private suspend fun handleReceive() {
        while (receiveJob?.isActive == true) {
            try {
                val buffer = ByteArray(headLength)
                input.readFully(buffer)
                val length = buffer.readUInt32BE(0) // prefix included
                val payload = ByteArray(length.toInt() - headLength)
                input.readFully(payload)

                val service = parseService(payload)
                val sso = parseSso(service)
                logger.debug("Received packet '${sso.command}' with sequence ${sso.sequence}")

                pending.remove(sso.sequence).also {
                    it?.complete(sso) ?: logger.warn("No pending request for sequence ${sso.sequence}")
                }
            } catch (e: Exception) {
                break
            }
        }
    }

    private fun buildSso(vm: QSecVM, cmd: String, payload: ByteArray, seq: Int): ByteArray = BytePacketBuilder().apply {
        barrier({
            writeInt(seq) // sequence
            writeInt(537217916) // appId
            writeInt(537217916) // appId
            writeFully(byteArrayOf(0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00))
            writeBytes(ByteArray(0), Prefix.UINT_32 or Prefix.INCLUDE_PREFIX) // tgt
            writeString(cmd, Prefix.UINT_32 or Prefix.INCLUDE_PREFIX) // command
            writeBytes(ByteArray(0), Prefix.UINT_32 or Prefix.INCLUDE_PREFIX) // msgCookie
            writeString(vm.envData.androidId, Prefix.UINT_32 or Prefix.INCLUDE_PREFIX) // androidId
            writeBytes(ByteArray(0), Prefix.UINT_32 or Prefix.INCLUDE_PREFIX) // ksid
            writeString("||", Prefix.UINT_16 or Prefix.INCLUDE_PREFIX) // imsi
            writeBytes(buildSsoReserve(vm, cmd, seq, payload), Prefix.UINT_32 or Prefix.INCLUDE_PREFIX) // signature
        }, Prefix.UINT_32 or Prefix.INCLUDE_PREFIX)
    }.apply { writeBytes(payload, Prefix.UINT_32 or Prefix.INCLUDE_PREFIX) }.build().readBytes()

    private fun buildService(sso: ByteArray): ByteArray = BytePacketBuilder().apply {
        barrier({
            writeInt(10)
            writeByte(if (ByteArray(0).isEmpty()) 2 else 1) // d2 flag
            writeBytes(ByteArray(0), Prefix.UINT_32 or Prefix.INCLUDE_PREFIX) // d2
            writeByte(0) // unknown
            writeString("0", Prefix.UINT_32 or Prefix.INCLUDE_PREFIX) // uin
            writeBytes(TEA.encrypt(sso, ByteArray(16)))
        }, Prefix.UINT_32 or Prefix.INCLUDE_PREFIX)
    }.build().readBytes()

    private fun buildSsoReserve(vm: QSecVM, cmd: String, seq: Int, buffer: ByteArray): ByteArray =
        QQSecuritySign.getSign(vm, vm.envData.qua, cmd, buffer, seq, "0").let {
            protobufOf(
                9 to 0,
                11 to 2052,
                12 to "",
                14 to 0,
                16 to "",
                18 to 0,
                19 to 1,
                20 to 1,
                21 to 0,
                24 to 1 to it.value.sign,
                24 to 2 to it.value.token,
                24 to 3 to it.value.extra,
                26 to 100,
                28 to 3,
            ).toByteArray()
        }

    private fun parseService(payload: ByteArray): ByteArray {
        val reader = ByteReadPacket(payload)

        val protocol = reader.readUInt()
        val authFlag = reader.readByte()
        val flag = reader.readByte()
        val uin = reader.readString(Prefix.UINT_32 or Prefix.INCLUDE_PREFIX)

        if (protocol != 10u && protocol != 11u) throw Exception("Unrecognized protocol: $protocol")

        val encrypted = reader.readBytes(reader.remaining.toInt())
        return when (authFlag) {
            0.toByte() -> encrypted
            1.toByte() -> throw Exception("Unsupported auth flag: $authFlag")
            2.toByte() -> TEA.decrypt(encrypted, ByteArray(16))
            else -> throw Exception("Unrecognized auth flag: $authFlag")
        }
    }

    private fun parseSso(service: ByteArray): SsoResponse {
        val reader = ByteReadPacket(service)

        val headLen = reader.readUInt()
        val sequence = reader.readUInt()
        val retCode = reader.readInt()
        val extra = reader.readString(Prefix.UINT_32 or Prefix.INCLUDE_PREFIX)
        val command = reader.readString(Prefix.UINT_32 or Prefix.INCLUDE_PREFIX)
        val msgCookieLength = reader.readInt() - 4
        val msgCookie = reader.readBytes(msgCookieLength)
        val isCompressed = reader.readInt() == 1
        var reserve = reader.readBytes(Prefix.UINT_32 or Prefix.INCLUDE_PREFIX)
        var payload = reader.readBytes(Prefix.UINT_32 or Prefix.INCLUDE_PREFIX)

        if (isCompressed) {
            val gzip = GZIPInputStream(payload.inputStream())
            val output = BytePacketBuilder()
            output.writeFully(gzip.readBytes())
            payload = output.build().readBytes()
        }

        return if (retCode == 0) {
            SsoResponse(retCode, command, payload, sequence.toInt())
        } else {
            SsoResponse(retCode, command, payload, sequence.toInt(), extra)
        }
    }
}