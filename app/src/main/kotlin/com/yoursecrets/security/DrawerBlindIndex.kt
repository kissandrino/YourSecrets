package com.yoursecrets.security

import com.yoursecrets.crypto.CryptoProvider
import com.yoursecrets.crypto.sha256
import com.yoursecrets.data.files.EncryptedFileStore
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File

/**
 * Cryptographic Blind Index (`drawer_filter.bin`) allowing the minimalist Home Launcher to hide
 * selected apps while the vault is locked—without storing plaintext package names or revealing
 * the exact hidden-app count on disk.
 *
 * Disk format:
 * - Magic: "YSBI" (4 bytes)
 * - Version: 1 (1 byte)
 * - InstallSalt: 32 random bytes
 * - EntryCount: int32 (padded with CSPRNG 32-byte decoy hashes to at least [MIN_PADDED_ENTRIES])
 * - Entries: shuffled 32-byte `SHA-256(installSalt || packageName)` digests
 */
class DrawerBlindIndex(private val indexFile: File) {

    @Volatile
    private var installSalt: ByteArray = ByteArray(0)

    @Volatile
    private var digestSet: Set<DigestKey> = emptySet()

    init {
        reloadFromDisk()
    }

    @Synchronized
    fun reloadFromDisk() {
        if (!indexFile.exists()) {
            installSalt = ByteArray(0)
            digestSet = emptySet()
            return
        }
        try {
            val bytes = indexFile.readBytes()
            DataInputStream(ByteArrayInputStream(bytes)).use { input ->
                val magic = ByteArray(MAGIC.size).also { input.readFully(it) }
                if (!magic.contentEquals(MAGIC)) return
                val version = input.readByte()
                if (version != VERSION) return
                val salt = ByteArray(SALT_SIZE).also { input.readFully(it) }
                val count = input.readInt()
                if (count < 0 || count > 10_000) return
                val loaded = HashSet<DigestKey>(count * 2)
                repeat(count) {
                    val digest = ByteArray(32).also { input.readFully(it) }
                    loaded.add(DigestKey(digest))
                }
                installSalt = salt
                digestSet = loaded
            }
        } catch (_: Throwable) {
            installSalt = ByteArray(0)
            digestSet = emptySet()
        }
    }

    @Synchronized
    fun updateHiddenPackages(packages: Set<String>) {
        if (packages.isEmpty()) {
            clear()
            return
        }
        val salt = if (installSalt.size == SALT_SIZE) {
            installSalt
        } else {
            CryptoProvider.randomBytes(SALT_SIZE)
        }

        val realDigests = packages.map { pkg ->
            DigestKey(sha256(salt, pkg.toByteArray(Charsets.UTF_8)))
        }
        val targetSize = maxOf(MIN_PADDED_ENTRIES, realDigests.size + 16)
        val combined = ArrayList<DigestKey>(targetSize)
        combined.addAll(realDigests)
        while (combined.size < targetSize) {
            combined.add(DigestKey(CryptoProvider.randomBytes(32)))
        }
        combined.shuffle(CryptoProvider.secureRandom)

        val baos = ByteArrayOutputStream()
        DataOutputStream(baos).use { out ->
            out.write(MAGIC)
            out.writeByte(VERSION.toInt())
            out.write(salt)
            out.writeInt(combined.size)
            for (entry in combined) {
                out.write(entry.bytes)
            }
        }

        indexFile.parentFile?.mkdirs()
        val tmp = File(indexFile.parentFile, indexFile.name + ".tmp")
        tmp.writeBytes(baos.toByteArray())
        if (!tmp.renameTo(indexFile)) {
            indexFile.writeBytes(baos.toByteArray())
            tmp.delete()
        }

        installSalt = salt
        digestSet = combined.toHashSet()
    }

    fun isHidden(packageName: String): Boolean {
        val salt = installSalt
        val set = digestSet
        if (salt.size != SALT_SIZE || set.isEmpty()) return false
        val digest = sha256(salt, packageName.toByteArray(Charsets.UTF_8))
        return set.contains(DigestKey(digest))
    }

    @Synchronized
    fun clear() {
        installSalt = ByteArray(0)
        digestSet = emptySet()
        EncryptedFileStore.secureDeleteFile(indexFile)
    }

    private class DigestKey(val bytes: ByteArray) {
        private val hash = bytes.contentHashCode()
        override fun equals(other: Any?): Boolean =
            this === other || (other is DigestKey && bytes.contentEquals(other.bytes))

        override fun hashCode(): Int = hash
    }

    companion object {
        private val MAGIC = byteArrayOf('Y'.code.toByte(), 'S'.code.toByte(), 'B'.code.toByte(), 'I'.code.toByte())
        private const val VERSION: Byte = 1
        private const val SALT_SIZE = 32
        const val MIN_PADDED_ENTRIES = 32
    }
}
