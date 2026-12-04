package com.yoursecrets.crypto

import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.GeneralSecurityException
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith

class ChunkedAeadStreamTest {

    private val key = CryptoProvider.randomBytes(32)

    @Test
    fun `round-trip empty, single byte, exact chunk boundary, and multi-chunk payloads`() {
        val sizes = listOf(0, 1, 65536, 65537, 300_000)
        val aad = "file-meta-v1".toByteArray()

        for (size in sizes) {
            val plain = CryptoProvider.randomBytes(size)
            val encOut = ByteArrayOutputStream()
            ChunkedAeadStream.encryptStream(key, ByteArrayInputStream(plain), encOut, aad)

            val decOut = ByteArrayOutputStream()
            ChunkedAeadStream.decryptStream(key, ByteArrayInputStream(encOut.toByteArray()), decOut, aad)
            assertContentEquals(plain, decOut.toByteArray(), "Mismatch for size=$size")
        }
    }

    @Test
    fun `bit flip in ciphertext fails authentication`() {
        val plain = CryptoProvider.randomBytes(150_000)
        val encOut = ByteArrayOutputStream()
        ChunkedAeadStream.encryptStream(key, ByteArrayInputStream(plain), encOut)
        val corrupted = encOut.toByteArray()
        corrupted[corrupted.size - 20] = (corrupted[corrupted.size - 20].toInt() xor 0x01).toByte()

        assertFailsWith<GeneralSecurityException> {
            ChunkedAeadStream.decryptStream(key, ByteArrayInputStream(corrupted), ByteArrayOutputStream())
        }
    }

    @Test
    fun `truncating stream before final chunk is detected and rejected`() {
        val plain = CryptoProvider.randomBytes(140_000)
        val encOut = ByteArrayOutputStream()
        ChunkedAeadStream.encryptStream(key, ByteArrayInputStream(plain), encOut)
        val full = encOut.toByteArray()
        // Drop the last chunk completely (truncate to first half)
        val truncated = full.copyOf(full.size / 2)

        assertFailsWith<GeneralSecurityException> {
            ChunkedAeadStream.decryptStream(key, ByteArrayInputStream(truncated), ByteArrayOutputStream())
        }
    }

    @Test
    fun `wrong header AAD fails authentication`() {
        val plain = "hello chunked world".toByteArray()
        val encOut = ByteArrayOutputStream()
        ChunkedAeadStream.encryptStream(key, ByteArrayInputStream(plain), encOut, "aad-1".toByteArray())

        assertFailsWith<GeneralSecurityException> {
            ChunkedAeadStream.decryptStream(
                key,
                ByteArrayInputStream(encOut.toByteArray()),
                ByteArrayOutputStream(),
                "aad-2".toByteArray()
            )
        }
    }

    @Test
    fun `trailing garbage after final chunk is rejected`() {
        val plain = "exact payload".toByteArray()
        val encOut = ByteArrayOutputStream()
        ChunkedAeadStream.encryptStream(key, ByteArrayInputStream(plain), encOut)
        val withGarbage = encOut.toByteArray() + byteArrayOf(0x42)

        assertFailsWith<GeneralSecurityException> {
            ChunkedAeadStream.decryptStream(key, ByteArrayInputStream(withGarbage), ByteArrayOutputStream())
        }
    }
}
