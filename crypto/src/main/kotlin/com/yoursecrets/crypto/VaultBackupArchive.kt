package com.yoursecrets.crypto

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.security.GeneralSecurityException
import java.util.Arrays

data class BackupEntrySource(
    val name: String,
    val sizeBytes: Long,
    val openInput: () -> InputStream
)

/**
 * Portable Post-Quantum Encrypted Backup Archive (`.ysvault`).
 *
 * Supports two envelope modes:
 * - [MODE_PASSPHRASE_HYBRID_PQ]: Argon2id protects an ephemeral ML-KEM-1024 + X25519 keypair,
 *   which wraps the archive's 256-bit DEK. Portable to any device with the passphrase.
 * - [MODE_RECIPIENT_PQ_PUBLIC_KEY]: Encapsulates the archive DEK directly to a vault's exported
 *   ML-KEM-1024 + X25519 public key (no passphrase needed to export, only matching vault private
 *   key can decrypt).
 *
 * All payload entries stream through [ChunkedAeadStream] with the full envelope header bound as AAD.
 */
object VaultBackupArchive {
    private val MAGIC = byteArrayOf('Y'.code.toByte(), 'S'.code.toByte(), 'B'.code.toByte(), 'K'.code.toByte())
    private const val VERSION: Byte = 1
    const val MODE_PASSPHRASE_HYBRID_PQ: Byte = 1
    const val MODE_RECIPIENT_PQ_PUBLIC_KEY: Byte = 2

    fun exportWithPassphrase(
        passphrase: ByteArray,
        entries: List<BackupEntrySource>,
        output: OutputStream,
        kdf: PasswordKdf,
        params: Argon2Params = Argon2Params()
    ) {
        val salt = CryptoProvider.randomBytes(32)
        val kek = kdf.deriveKey(passphrase, salt, params)
        val dek = CryptoProvider.randomBytes(32)

        try {
            HybridKem.generateKeyPair().use { ephKp ->
                val serializedPriv = ephKp.privateKey.serialize()
                val encPriv = try {
                    AeadCipher.encrypt(kek, serializedPriv, "ysbk-priv".toByteArray(Charsets.UTF_8))
                } finally {
                    Arrays.fill(serializedPriv, 0.toByte())
                }
                val encapResult = HybridKem.encapsulate(ephKp.publicKey)
                val wrappedDek = encapResult.sharedSecret.use { hybridKey ->
                    AeadCipher.encrypt(hybridKey.borrow(), dek, "ysbk-dek".toByteArray(Charsets.UTF_8))
                }

                val headerBaos = ByteArrayOutputStream()
                DataOutputStream(headerBaos).use { hOut ->
                    hOut.write(MAGIC)
                    hOut.writeByte(VERSION.toInt())
                    hOut.writeByte(MODE_PASSPHRASE_HYBRID_PQ.toInt())
                    hOut.write(salt)
                    hOut.writeInt(params.memoryKiB)
                    hOut.writeInt(params.iterations)
                    hOut.writeInt(params.parallelism)
                    hOut.writeInt(params.outputLen)

                    val pubBytes = ephKp.publicKey.serialize()
                    hOut.writeInt(pubBytes.size)
                    hOut.write(pubBytes)

                    hOut.writeInt(encPriv.size)
                    hOut.write(encPriv)

                    val encapBytes = encapResult.encapsulation.serialize()
                    hOut.writeInt(encapBytes.size)
                    hOut.write(encapBytes)

                    hOut.writeInt(wrappedDek.size)
                    hOut.write(wrappedDek)
                }
                val headerBytes = headerBaos.toByteArray()
                output.write(headerBytes)
                writeEncryptedEntries(dek, headerBytes, entries, output)
            }
        } finally {
            Arrays.fill(kek, 0.toByte())
            Arrays.fill(dek, 0.toByte())
        }
    }

    fun exportForPublicKey(
        recipientPublicKey: HybridPublicKey,
        entries: List<BackupEntrySource>,
        output: OutputStream
    ) {
        val dek = CryptoProvider.randomBytes(32)
        try {
            val encapResult = HybridKem.encapsulate(recipientPublicKey)
            val wrappedDek = encapResult.sharedSecret.use { hybridKey ->
                AeadCipher.encrypt(hybridKey.borrow(), dek, "ysbk-dek".toByteArray(Charsets.UTF_8))
            }
            val headerBaos = ByteArrayOutputStream()
            DataOutputStream(headerBaos).use { hOut ->
                hOut.write(MAGIC)
                hOut.writeByte(VERSION.toInt())
                hOut.writeByte(MODE_RECIPIENT_PQ_PUBLIC_KEY.toInt())

                val pubFp = sha256(recipientPublicKey.mlKemPub, recipientPublicKey.x25519Pub)
                hOut.write(pubFp)

                val encapBytes = encapResult.encapsulation.serialize()
                hOut.writeInt(encapBytes.size)
                hOut.write(encapBytes)

                hOut.writeInt(wrappedDek.size)
                hOut.write(wrappedDek)
            }
            val headerBytes = headerBaos.toByteArray()
            output.write(headerBytes)
            writeEncryptedEntries(dek, headerBytes, entries, output)
        } finally {
            Arrays.fill(dek, 0.toByte())
        }
    }

    fun readArchiveMode(input: InputStream): Byte {
        val dataIn = DataInputStream(input)
        val magic = ByteArray(MAGIC.size).also { dataIn.readFully(it) }
        if (!magic.contentEquals(MAGIC)) throw GeneralSecurityException("Not a valid .ysvault archive")
        val version = dataIn.readByte()
        if (version != VERSION) throw GeneralSecurityException("Unsupported .ysvault version: $version")
        return dataIn.readByte()
    }

    fun importWithPassphrase(
        input: InputStream,
        passphrase: ByteArray,
        kdf: PasswordKdf,
        onEntry: (name: String, entryStream: InputStream, sizeBytes: Long) -> Unit
    ) {
        val dataIn = DataInputStream(input)
        val headerCapture = ByteArrayOutputStream()
        val teeOut = DataOutputStream(headerCapture)

        val magic = ByteArray(MAGIC.size).also { dataIn.readFully(it); teeOut.write(it) }
        if (!magic.contentEquals(MAGIC)) throw GeneralSecurityException("Invalid .ysvault magic")
        val version = dataIn.readByte().also { teeOut.writeByte(it.toInt()) }
        if (version != VERSION) throw GeneralSecurityException("Unsupported .ysvault version: $version")
        val mode = dataIn.readByte().also { teeOut.writeByte(it.toInt()) }
        if (mode != MODE_PASSPHRASE_HYBRID_PQ) {
            throw GeneralSecurityException("Archive is encrypted for a PQ public key, not a passphrase")
        }

        val salt = ByteArray(32).also { dataIn.readFully(it); teeOut.write(it) }
        val memKiB = dataIn.readInt().also { teeOut.writeInt(it) }
        val iters = dataIn.readInt().also { teeOut.writeInt(it) }
        val par = dataIn.readInt().also { teeOut.writeInt(it) }
        val outLen = dataIn.readInt().also { teeOut.writeInt(it) }
        val params = Argon2Params(memKiB, iters, par, outLen)

        val pubBytes = readFramedBytes(dataIn, teeOut, maxLen = 65536)
        val encPriv = readFramedBytes(dataIn, teeOut, maxLen = 65536)
        val encapBytes = readFramedBytes(dataIn, teeOut, maxLen = 65536)
        val wrappedDek = readFramedBytes(dataIn, teeOut, maxLen = 1024)
        val headerBytes = headerCapture.toByteArray()

        val kek = kdf.deriveKey(passphrase, salt, params)
        val serializedPriv = try {
            AeadCipher.decrypt(kek, encPriv, "ysbk-priv".toByteArray(Charsets.UTF_8))
        } finally {
            Arrays.fill(kek, 0.toByte())
        }

        val pubKey = HybridPublicKey.deserialize(pubBytes)
        val encap = HybridEncapsulation.deserialize(encapBytes)
        val dek = HybridPrivateKey.deserialize(serializedPriv).use { privKey ->
            Arrays.fill(serializedPriv, 0.toByte())
            HybridKem.decapsulate(privKey, pubKey, encap).use { hybridKey ->
                AeadCipher.decrypt(hybridKey.borrow(), wrappedDek, "ysbk-dek".toByteArray(Charsets.UTF_8))
            }
        }
        try {
            readEncryptedEntries(dek, headerBytes, input, onEntry)
        } finally {
            Arrays.fill(dek, 0.toByte())
        }
    }

    fun importWithPrivateKey(
        input: InputStream,
        recipientPublicKey: HybridPublicKey,
        recipientPrivateKey: HybridPrivateKey,
        onEntry: (name: String, entryStream: InputStream, sizeBytes: Long) -> Unit
    ) {
        val dataIn = DataInputStream(input)
        val headerCapture = ByteArrayOutputStream()
        val teeOut = DataOutputStream(headerCapture)

        val magic = ByteArray(MAGIC.size).also { dataIn.readFully(it); teeOut.write(it) }
        if (!magic.contentEquals(MAGIC)) throw GeneralSecurityException("Invalid .ysvault magic")
        val version = dataIn.readByte().also { teeOut.writeByte(it.toInt()) }
        if (version != VERSION) throw GeneralSecurityException("Unsupported .ysvault version: $version")
        val mode = dataIn.readByte().also { teeOut.writeByte(it.toInt()) }
        if (mode != MODE_RECIPIENT_PQ_PUBLIC_KEY) {
            throw GeneralSecurityException("Archive requires a passphrase, not a PQ private key")
        }

        val expectedFp = ByteArray(32).also { dataIn.readFully(it); teeOut.write(it) }
        val actualFp = sha256(recipientPublicKey.mlKemPub, recipientPublicKey.x25519Pub)
        if (!constantTimeEquals(expectedFp, actualFp)) {
            throw GeneralSecurityException("Backup recipient PQ public key does not match this vault")
        }

        val encapBytes = readFramedBytes(dataIn, teeOut, maxLen = 65536)
        val wrappedDek = readFramedBytes(dataIn, teeOut, maxLen = 1024)
        val headerBytes = headerCapture.toByteArray()

        val encap = HybridEncapsulation.deserialize(encapBytes)
        val dek = HybridKem.decapsulate(recipientPrivateKey, recipientPublicKey, encap).use { hybridKey ->
            AeadCipher.decrypt(hybridKey.borrow(), wrappedDek, "ysbk-dek".toByteArray(Charsets.UTF_8))
        }
        try {
            readEncryptedEntries(dek, headerBytes, input, onEntry)
        } finally {
            Arrays.fill(dek, 0.toByte())
        }
    }

    private fun writeEncryptedEntries(
        dek: ByteArray,
        headerBytes: ByteArray,
        entries: List<BackupEntrySource>,
        output: OutputStream
    ) {
        ChunkedAeadStream.openEncryptingOutputStream(dek, output, headerAad = headerBytes).use { encOut ->
            val dataOut = DataOutputStream(encOut)
            dataOut.writeInt(entries.size)
            val buf = ByteArray(16384)
            try {
                for (entry in entries) {
                    val nameBytes = entry.name.toByteArray(Charsets.UTF_8)
                    dataOut.writeInt(nameBytes.size)
                    dataOut.write(nameBytes)
                    dataOut.writeLong(entry.sizeBytes)
                    var written = 0L
                    entry.openInput().use { inStream ->
                        while (true) {
                            val n = inStream.read(buf)
                            if (n <= 0) break
                            dataOut.write(buf, 0, n)
                            written += n
                        }
                    }
                    require(written == entry.sizeBytes) {
                        "Entry '${entry.name}' size mismatch: expected ${entry.sizeBytes}, wrote $written"
                    }
                }
                dataOut.flush()
            } finally {
                Arrays.fill(buf, 0.toByte())
            }
        }
    }

    private fun readEncryptedEntries(
        dek: ByteArray,
        headerBytes: ByteArray,
        input: InputStream,
        onEntry: (name: String, entryStream: InputStream, sizeBytes: Long) -> Unit
    ) {
        ChunkedAeadStream.openDecryptingInputStream(dek, input, headerAad = headerBytes).use { decIn ->
            val dataIn = DataInputStream(decIn)
            val count = dataIn.readInt()
            require(count in 0..1_000_000) { "Corrupt backup entry count: $count" }
            repeat(count) {
                val nameLen = dataIn.readInt()
                require(nameLen in 1..4096) { "Invalid backup entry name length: $nameLen" }
                val nameBytes = ByteArray(nameLen).also { dataIn.readFully(it) }
                val name = String(nameBytes, Charsets.UTF_8)
                val sizeBytes = dataIn.readLong()
                require(sizeBytes >= 0L) { "Negative entry size for $name" }
                val bounded = BoundedInputStream(dataIn, sizeBytes)
                onEntry(name, bounded, sizeBytes)
                bounded.drainRemaining()
            }
        }
    }

    private fun readFramedBytes(
        dataIn: DataInputStream,
        teeOut: DataOutputStream,
        maxLen: Int
    ): ByteArray {
        val len = dataIn.readInt().also { teeOut.writeInt(it) }
        require(len in 1..maxLen) { "Invalid framed field length: $len" }
        return ByteArray(len).also {
            dataIn.readFully(it)
            teeOut.write(it)
        }
    }

    private class BoundedInputStream(
        private val delegate: InputStream,
        private var remaining: Long
    ) : InputStream() {
        override fun read(): Int {
            if (remaining <= 0L) return -1
            val b = delegate.read()
            if (b >= 0) remaining--
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (remaining <= 0L) return -1
            val toRead = minOf(len.toLong(), remaining).toInt()
            val n = delegate.read(b, off, toRead)
            if (n > 0) remaining -= n
            return n
        }

        fun drainRemaining() {
            val skipBuf = ByteArray(4096)
            while (remaining > 0L) {
                val n = read(skipBuf, 0, minOf(skipBuf.size.toLong(), remaining).toInt())
                if (n <= 0) throw GeneralSecurityException("Truncated archive entry payload")
            }
        }
    }
}
