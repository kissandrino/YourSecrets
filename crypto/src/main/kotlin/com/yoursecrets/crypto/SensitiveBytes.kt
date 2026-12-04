package com.yoursecrets.crypto

import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import java.io.Closeable
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Arrays

/**
 * Wraps sensitive key material in a [Closeable] container that deterministically zeroes the
 * underlying byte array when closed.
 */
class SensitiveBytes(private val raw: ByteArray) : Closeable {
    @Volatile
    private var closed = false

    val size: Int
        get() = raw.size

    fun borrow(): ByteArray {
        check(!closed) { "SensitiveBytes has already been zeroed/closed" }
        return raw
    }

    fun copyOf(): ByteArray {
        check(!closed) { "SensitiveBytes has already been zeroed/closed" }
        return raw.copyOf()
    }

    override fun close() {
        if (!closed) {
            closed = true
            Arrays.fill(raw, 0.toByte())
        }
    }
}

inline fun <T> ByteArray.useZeroing(block: (ByteArray) -> T): T {
    try {
        return block(this)
    } finally {
        Arrays.fill(this, 0.toByte())
    }
}

fun CharArray.toUtf8Sensitive(zeroCharsAfter: Boolean = false): SensitiveBytes {
    val charBuf = CharBuffer.wrap(this)
    val byteBuf: ByteBuffer = StandardCharsets.UTF_8.encode(charBuf)
    val bytes = ByteArray(byteBuf.remaining())
    byteBuf.get(bytes)
    if (byteBuf.hasArray()) {
        Arrays.fill(byteBuf.array(), 0.toByte())
    }
    if (zeroCharsAfter) {
        Arrays.fill(this, '\u0000')
    }
    return SensitiveBytes(bytes)
}

fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

fun sha256(vararg parts: ByteArray): ByteArray {
    val digest = MessageDigest.getInstance("SHA-256")
    for (part in parts) {
        digest.update(part)
    }
    return digest.digest()
}

fun hkdfSha512(
    ikm: ByteArray,
    salt: ByteArray,
    info: ByteArray,
    length: Int = 32
): ByteArray {
    require(length > 0) { "HKDF output length must be positive" }
    val generator = HKDFBytesGenerator(SHA512Digest())
    generator.init(HKDFParameters(ikm, salt, info))
    val okm = ByteArray(length)
    generator.generateBytes(okm, 0, length)
    return okm
}

fun ByteArray.toHexString(): String {
    val hexChars = "0123456789abcdef".toCharArray()
    val result = CharArray(size * 2)
    for (i in indices) {
        val v = this[i].toInt() and 0xFF
        result[i * 2] = hexChars[v ushr 4]
        result[i * 2 + 1] = hexChars[v and 0x0F]
    }
    return String(result)
}
