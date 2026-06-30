package  org.open.kqunidbg.ext

//
//suspend fun PipelineContext<Unit, ApplicationCall>.fetchSalt(): ByteArray {
//    val uin = fetchOrThrow("uin").toLong()
//    val data = fetchOrThrow("data")
//    val guid = fetchOrThrow("guid")
//    val mode = (fetchOrNull("mode") ?: when(data) {
//        "810_d", "810_a", "810_f", "810_9" -> "v2"
//        "810_2", "810_25", "810_7", "810_24" -> "v1"
//        "812_a" -> "v3"
//        "812_5" -> "v4"
//        else -> ""
//    }).also {
//        if (it.isEmpty()) failure(-2, "无法识别的data参数，请自行决断")
//    }
//
//    return when (mode) {
//        "v1" -> {
//            val version = fetchOrThrow("ver")
//            val sub = data.substring(4).toInt(16)
//            val guidBytes = guid.hex2ByteArray()
//            BytePacketBuilder().apply {
//                writeLong(uin)
//                writeShort(guidBytes.size.toShort())
//                writeFully(guidBytes)
//                writeShort(version.length.toShort())
//                writeFully(version.toByteArray())
//                writeInt(sub)
//            }.build().readBytes()
//        }
//        "v2" -> {
//            val version = fetchOrThrow("ver")
//            val guidBytes = guid.hex2ByteArray()
//            val sub = data.substring(4).toInt(16)
//            BytePacketBuilder().apply {
//                writeInt(0)
//                writeShort(guidBytes.size.toShort())
//                writeFully(guidBytes)
//                writeShort(version.length.toShort())
//                writeFully(version.toByteArray())
//                writeInt(sub)
//                writeInt(0)
//            }.build().readBytes()
//        }
//        "v3" -> { // 812_a
//            val version = fetchOrThrow("ver")
//            val phone = fetchOrThrow("phone").toByteArray() // 86-xxx
//            BytePacketBuilder().apply {
//                writeFully(phone)
//                writeShort(0)
//                writeShort(version.length.toShort())
//                writeFully(version.toByteArray())
//                writeShort(0)
//            }.build().readBytes()
//        }
//        "v4" -> { // 812_5
//            val receipt = fetchOrThrow("receipt").toByteArray()
//            val code = fetchOrThrow("code")
//            val key = MD5.toMD5Byte(code)
//            val encrypt = TEA.encrypt(receipt, key)
//            BytePacketBuilder().apply {
//                writeFully(receipt)
//                writeShort(encrypt.size.toShort())
//                writeFully(encrypt)
//            }.build().readBytes()
//        }
//        else -> {
//            EMPTY_BYTE_ARRAY
//        }
//    }
//}