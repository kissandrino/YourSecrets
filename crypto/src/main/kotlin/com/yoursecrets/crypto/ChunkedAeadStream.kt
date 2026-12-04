package com.yoursecrets.crypto

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.util.Arrays

/**
 * Streaming AES-256-GCM encryption in 64 KiB authenticated chunks.
 *
 * Wire format:
 * - Magic: "YSCF" (4 bytes)
 * - Version: 1 (1 byte)
 * - ChunkSize: int32 (4 bytes)
 * - NoncePrefix: 8 random bytes
 * - FileId: 16 random bytes
 * - Chunks: [int32 encryptedLen][encryptedChunkBytes]...
 *
 * Each chunk uses deterministic nonce `noncePrefix (8B) || chunkIndex (4B)` and AAD
 * `headerAad || fileId (16B) || chunkIndex (4B) || isFinal (1B)`.
 * This prevents chunk reordering, truncation, cross-file swaps, and trailing garbage.
 */
object ChunkedAeadStream {
    private val MAGIC = byteArrayOf('Y'.code.toByte(), 'S'.code.toByte(), 'C'.code.toByte(), 'F'.code.toByte())
    private const val VERSION: Byte = 1
    const val DEFAULT_CHUNK_SIZE = 65536
    private const val NONCE_PREFIX_SIZE = 8
    private const val FILE_ID_SIZE = 16

    fun encryptStream(
        key: ByteArray,
        input: InputStream,
        output: OutputStream,
        headerAad: ByteArray = ByteArray(0),
        chunkSize: Int = DEFAULT_CHUNK_SIZE
    ) {
        openEncryptingOutputStream(key, output, headerAad, chunkSize).use { encOut ->
            val buf = ByteArray(16384)
            while (true) {
                val read = input.read(buf)
                if (read <= 0) break
                encOut.write(buf, 0, read)
            }
            Arrays.fill(buf, 0.toByte())
        }
    }

    fun decryptStream(
        key: ByteArray,
        input: InputStream,
        output: OutputStream,
        headerAad: ByteArray = ByteArray(0)
    ) {
        openDecryptingInputStream(key, input, headerAad).use { decIn ->
            val buf = ByteArray(16384)
            while (true) {
                val read = decIn.read(buf)
                if (read <= 0) break
                output.write(buf, 0, read)
            }
            Arrays.fill(buf, 0.toByte())
        }
    }

    fun openEncryptingOutputStream(
        key: ByteArray,
        output: OutputStream,
        headerAad: ByteArray = ByteArray(0),
        chunkSize: Int = DEFAULT_CHUNK_SIZE
    ): OutputStream {
        require(key.size == AeadCipher.KEY_SIZE_BYTES) { "Expected 256-bit key" }
        require(chunkSize in 1024..(4 * 1024 * 1024)) { "Invalid chunkSize: $chunkSize" }

        val noncePrefix = CryptoProvider.randomBytes(NONCE_PREFIX_SIZE)
        val fileId = CryptoProvider.randomBytes(FILE_ID_SIZE)
        val dataOut = DataOutputStream(output)
        dataOut.write(MAGIC)
        dataOut.writeByte(VERSION.toInt())
        dataOut.writeInt(chunkSize)
        dataOut.write(noncePrefix)
        dataOut.write(fileId)

        return object : OutputStream() {
            private val keyCopy = key.copyOf()
            private val aadCopy = headerAad.copyOf()
            private val chunkBuf = ByteArray(chunkSize)
            private var buffered = 0
            private var chunkIndex = 0
            private var closed = false

            override fun write(b: Int) {
                check(!closed) { "Stream already closed" }
                if (buffered == chunkSize) {
                    flushChunk(isFinal = false)
                }
                chunkBuf[buffered++] = b.toByte()
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                check(!closed) { "Stream already closed" }
                var offset = off
                var remaining = len
                while (remaining > 0) {
                    if (buffered == chunkSize) {
                        flushChunk(isFinal = false)
                    }
                    val toCopy = minOf(remaining, chunkSize - buffered)
                    System.arraycopy(b, offset, chunkBuf, buffered, toCopy)
                    buffered += toCopy
                    offset += toCopy
                    remaining -= toCopy
                }
            }

            private fun flushChunk(isFinal: Boolean) {
                val nonce = buildNonce(noncePrefix, chunkIndex)
                val aad = buildChunkAad(aadCopy, fileId, chunkIndex, isFinal)
                val encrypted = AeadCipher.encryptWithNonce(
                    key = keyCopy,
                    nonce12 = nonce,
                    plaintext = chunkBuf,
                    plaintextLen = buffered,
                    aad = aad
                )
                dataOut.writeInt(encrypted.size)
                dataOut.write(encrypted)
                buffered = 0
                chunkIndex++
            }

            override fun close() {
                if (!closed) {
                    closed = true
                    try {
                        flushChunk(isFinal = true)
                        dataOut.flush()
                    } finally {
                        Arrays.fill(chunkBuf, 0.toByte())
                        Arrays.fill(keyCopy, 0.toByte())
                    }
                }
            }
        }
    }

    fun openDecryptingInputStream(
        key: ByteArray,
        input: InputStream,
        headerAad: ByteArray = ByteArray(0)
    ): InputStream {
        require(key.size == AeadCipher.KEY_SIZE_BYTES) { "Expected 256-bit key" }
        val dataIn = DataInputStream(input)

        val magic = ByteArray(MAGIC.size)
        dataIn.readFully(magic)
        if (!magic.contentEquals(MAGIC)) {
            throw GeneralSecurityException("Invalid ChunkedAeadStream magic header")
        }
        val version = dataIn.readByte()
        if (version != VERSION) {
            throw GeneralSecurityException("Unsupported ChunkedAeadStream version: $version")
        }
        val chunkSize = dataIn.readInt()
        if (chunkSize !in 1024..(4 * 1024 * 1024)) {
            throw GeneralSecurityException("Invalid chunkSize in stream: $chunkSize")
        }
        val noncePrefix = ByteArray(NONCE_PREFIX_SIZE).also { dataIn.readFully(it) }
        val fileId = ByteArray(FILE_ID_SIZE).also { dataIn.readFully(it) }

        return object : InputStream() {
            private val keyCopy = key.copyOf()
            private val aadCopy = headerAad.copyOf()
            private var currentPlain: ByteArray = ByteArray(0)
            private var pos = 0
            private var chunkIndex = 0
            private var reachedFinal = false
            private var closed = false

            private fun ensureChunkLoaded(): Boolean {
                if (pos < currentPlain.size) return true
                if (reachedFinal) return false

                val encryptedLen = try {
                    dataIn.readInt()
                } catch (e: EOFException) {
                    throw GeneralSecurityException("Stream truncated before final authenticated chunk", e)
                }
                if (encryptedLen < 16 || encryptedLen > chunkSize + 16) {
                    throw GeneralSecurityException("Corrupt encrypted chunk length: $encryptedLen")
                }
                val encryptedBytes = ByteArray(encryptedLen)
                try {
                    dataIn.readFully(encryptedBytes)
                } catch (e: EOFException) {
                    throw GeneralSecurityException("Stream truncated inside encrypted chunk", e)
                }

                // Check whether another chunk follows so we know expected isFinal?
                // No: AES-GCM verifies our explicit isFinal hypothesis! First try non-final; if
                // tag fails, try final (or try final first? Wait: trying non-final vs final):
                // If an attacker truncates a stream after a non-final chunk, trying final will FAIL
                // authentication because the sender authenticated with isFinal=0!
                // Wait: what if there's only 1 chunk? Then sender authenticated with isFinal=1.
                // Checking EOF immediately after trying isFinal=1 ensures no trailing bytes exist.
                val nonce = buildNonce(noncePrefix, chunkIndex)
                val plain: ByteArray = try {
                    // Check if we can peek next byte after reading? Better: try isFinal=false first,
                    // unless we verify EOF right after isFinal=true!
                    try {
                        val aadNonFinal = buildChunkAad(aadCopy, fileId, chunkIndex, isFinal = false)
                        AeadCipher.decryptWithNonce(keyCopy, nonce, encryptedBytes, aadNonFinal)
                    } catch (_: GeneralSecurityException) {
                        val aadFinal = buildChunkAad(aadCopy, fileId, chunkIndex, isFinal = true)
                        val decryptedFinal = AeadCipher.decryptWithNonce(keyCopy, nonce, encryptedBytes, aadFinal)
                        val trailing = input.read()
                        if (trailing != -1) {
                            throw GeneralSecurityException("Unexpected trailing bytes after final chunk")
                        }
                        reachedFinal = true
                        decryptedFinal
                    }
                } catch (e: GeneralSecurityException) {
                    throw e
                }

                Arrays.fill(currentPlain, 0.toByte())
                currentPlain = plain
                pos = 0
                chunkIndex++
                return if (currentPlain.isEmpty() && reachedFinal) {
                    false
                } else {
                    true
                }
            }

            override fun read(): Int {
                if (closed) throw IOException("Stream closed")
                while (true) {
                    if (!ensureChunkLoaded()) return -1
                    if (pos < currentPlain.size) {
                        return currentPlain[pos++].toInt() and 0xFF
                    }
                }
            }

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (closed) throw IOException("Stream closed")
                if (len == 0) return 0
                while (true) {
                    if (!ensureChunkLoaded()) return -1
                    val available = currentPlain.size - pos
                    if (available > 0) {
                        val toCopy = minOf(len, available)
                        System.arraycopy(currentPlain, pos, b, off, toCopy)
                        pos += toCopy
                        return toCopy
                    }
                }
            }

            override fun close() {
                if (!closed) {
                    closed = true
                    Arrays.fill(currentPlain, 0.toByte())
                    Arrays.fill(keyCopy, 0.toByte())
                }
            }
        }
    }

    private fun buildNonce(prefix: ByteArray, chunkIndex: Int): ByteArray =
        ByteBuffer.allocate(AeadCipher.IV_SIZE_BYTES)
            .put(prefix)
            .putInt(chunkIndex)
            .array()

    private fun buildChunkAad(
        headerAad: ByteArray,
        fileId: ByteArray,
        chunkIndex: Int,
        isFinal: Boolean
    ): ByteArray =
        ByteBuffer.allocate(headerAad.size + FILE_ID_SIZE + 4 + 1)
            .put(headerAad)
            .put(fileId)
            .putInt(chunkIndex)
            .put(if (isFinal) 1.toByte() else 0.toByte())
            .array()
}
