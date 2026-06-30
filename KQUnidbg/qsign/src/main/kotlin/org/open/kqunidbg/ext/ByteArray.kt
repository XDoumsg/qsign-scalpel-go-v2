package  org.open.kqunidbg.ext

import  org.open.kqunidbg.utils.BytesUtil
import java.util.*
import kotlin.experimental.xor

@JvmOverloads fun String.hex2ByteArray(replace: Boolean = false): ByteArray {
    val s = if (replace) this.replace(" ", "")
        .replace("\n", "")
        .replace("\t", "")
        .replace("\r", "") else this
    val bs = ByteArray(s.length / 2)
    for (i in 0 until s.length / 2) {
        bs[i] = s.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
    return bs
}

@JvmOverloads fun ByteArray.toHexString(uppercase: Boolean = true): String = this.joinToString("") {
    (it.toInt() and 0xFF).toString(16)
        .padStart(2, '0')
        .let { s -> if (uppercase) s.lowercase(Locale.getDefault()) else s }
}

fun ByteArray.xor(key: ByteArray): ByteArray {
    val result = ByteArray(this.size)
    for (i in 0 until this.size) {
        result[i] = (this[i] xor key[i % key.size] xor ((i and 0xFF).toByte()))
    }
    return result
}

fun ByteArray.xor(key: Byte = 0): ByteArray {
    val result = ByteArray(this.size)
    for (i in 0 until this.size) {
        result[i] = (this[i] xor key)
    }
    return result
}

fun ByteArray.sub(offset: Int, length: Int) = BytesUtil.subByte(this, offset, length)

fun ByteArray.toAsciiHexString() = joinToString("") {
    if (it in 32..127) it.toInt().toChar().toString() else "{${
        it.toUByte().toString(16).padStart(2, '0').uppercase(
            Locale.getDefault())
    }}"
}

fun ByteArray.indexOf(pattern: ByteArray): Int {
    for (i in 0 until this.size - pattern.size) {
        if (this.sliceArray(i until i + pattern.size).contentEquals(pattern)) {
            return i
        }
    }
    
    return -1
}

fun ByteArray.indexOfBatch(vararg pattern: ByteArray): Int {
    for (p in pattern) {
        for (i in 0 until this.size - p.size) {
            if (this.sliceArray(i until i + p.size).contentEquals(p)) {
                return i
            }
        }
    }

    return -1
}

internal fun ByteArray.readUInt32BE(offset: Int): Long {
    return ((this[offset].toUInt() shl 24) or
            ((this[offset + 1].toUInt() and 0xffu) shl 16) or
            ((this[offset + 2].toUInt() and 0xffu) shl 8) or
            (this[offset + 3].toUInt() and 0xffu)).toLong()
}

internal fun ByteArray.toBitString(): String {
    val sb = StringBuilder()
    for (b in this) {
        for (i in 7 downTo 0) {
            sb.append(if ((b.toInt() shr i) and 1 == 1) '1' else '0')
        }
        
        sb.append(' ')
    }
    return sb.toString()
}