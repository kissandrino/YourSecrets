package com.yoursecrets.crypto

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.security.GeneralSecurityException
import java.util.Arrays

enum class VaultProfileRole(val code: Byte) {
    REAL(1),
    DECOY(2);

    companion object {
        fun fromCode(code: Byte): VaultProfileRole =
            entries.firstOrNull { it.code == code }
                ?: throw GeneralSecurityException("Unknown VaultProfileRole: $code")
    }
}

enum class DuressAction(val code: Byte) {
    NONE(0),
    OPEN_DECOY(1),
    WIPE_REAL_AND_OPEN_DECOY(2),
    WIPE_REAL_ONLY(3);

    companion object {
        fun fromCode(code: Byte): DuressAction =
            entries.firstOrNull { it.code == code }
                ?: throw GeneralSecurityException("Unknown DuressAction: $code")
    }
}

class DerivedVaultKeys(
    val vmk: SensitiveBytes,
    val sqlCipherHexKey: SensitiveBytes,
    val fileWrapKey: SensitiveBytes,
    val backupIdentityKey: SensitiveBytes,
    val blindIndexKey: SensitiveBytes
) : Closeable {
    override fun close() {
        vmk.close()
        sqlCipherHexKey.close()
        fileWrapKey.close()
        backupIdentityKey.close()
        blindIndexKey.close()
    }
}

class UnlockedKeyringSession(
    val role: VaultProfileRole,
    val duressAction: DuressAction,
    val keys: DerivedVaultKeys,
    val pqPublicKey: HybridPublicKey,
    val pqPrivateKey: HybridPrivateKey
) : Closeable {
    override fun close() {
        keys.close()
        pqPrivateKey.close()
    }
}

private data class EncryptedKeySlot(
    val slotId: ByteArray,
    val salt: ByteArray,
    val argon2Params: Argon2Params,
    val pqPublicKey: HybridPublicKey,
    val encryptedPqPrivateKey: ByteArray,
    val hybridEncapsulation: HybridEncapsulation,
    val encryptedSlotPayload: ByteArray
)

/**
 * Post-Quantum Hybrid Keyring (`vault_header.bin`).
 *
 * Stores uniform fixed-size CSPRNG-padded slots (8192 bytes each) so Real and Decoy/Duress
 * profiles cannot be distinguished by size on disk. Each slot wraps an ML-KEM-1024 + X25519
 * private key with Argon2id, and wraps the Vault Master Key (VMK) with the Hybrid KEM shared
 * secret.
 */
object VaultKeyring {
    private val MAGIC = byteArrayOf('Y'.code.toByte(), 'S'.code.toByte(), 'V'.code.toByte(), 'K'.code.toByte())
    private const val VERSION: Byte = 1
    const val SLOT_FIXED_SIZE = 8192
    private const val SALT_SIZE = 32
    private const val SLOT_ID_SIZE = 16
    private const val VMK_SIZE = 32

    fun createInitialKeyring(
        realSecret: ByteArray,
        kdf: PasswordKdf,
        params: Argon2Params = Argon2Params()
    ): Pair<ByteArray, UnlockedKeyringSession> {
        val vmk = CryptoProvider.randomBytes(VMK_SIZE)
        val slot = buildSlot(
            secret = realSecret,
            role = VaultProfileRole.REAL,
            duressAction = DuressAction.NONE,
            vmk = vmk,
            kdf = kdf,
            params = params
        )
        Arrays.fill(vmk, 0.toByte())
        val header = serializeHeader(listOf(slot))
        val session = unlock(header, realSecret, kdf)
            ?: throw IllegalStateException("Newly created keyring failed self-unlock")
        return header to session
    }

    fun addOrReplaceDecoySlot(
        headerBytes: ByteArray,
        decoySecret: ByteArray,
        duressAction: DuressAction,
        kdf: PasswordKdf,
        params: Argon2Params = Argon2Params()
    ): ByteArray {
        require(duressAction != DuressAction.NONE) { "Decoy slot requires a non-NONE DuressAction" }
        val existingSlots = parseHeader(headerBytes)
        require(existingSlots.isNotEmpty()) { "Cannot add decoy slot to empty keyring" }

        // Ensure decoy secret doesn't collide with existing real secret by replacing slot index 1
        // (slot 0 is Real when 2 slots exist, or sole slot). Keep slot 0, replace any slot >= 1.
        val realSlot = existingSlots.first()
        val decoyVmk = CryptoProvider.randomBytes(VMK_SIZE)
        val decoySlot = buildSlot(
            secret = decoySecret,
            role = VaultProfileRole.DECOY,
            duressAction = duressAction,
            vmk = decoyVmk,
            kdf = kdf,
            params = params
        )
        Arrays.fill(decoyVmk, 0.toByte())
        return serializeHeader(listOf(realSlot, decoySlot))
    }

    fun removeDecoySlot(headerBytes: ByteArray): ByteArray {
        val slots = parseHeader(headerBytes)
        if (slots.size <= 1) return headerBytes
        return serializeHeader(listOf(slots.first()))
    }

    fun changePrimarySecret(
        headerBytes: ByteArray,
        currentSecret: ByteArray,
        newSecret: ByteArray,
        kdf: PasswordKdf,
        params: Argon2Params = Argon2Params()
    ): ByteArray {
        val slots = parseHeader(headerBytes)
        var targetIndex = -1
        var matchedSession: UnlockedKeyringSession? = null
        for (i in slots.indices) {
            val attempt = tryUnlockSlot(slots[i], currentSecret, kdf)
            if (attempt != null) {
                targetIndex = i
                matchedSession = attempt
                break
            }
        }
        val session = matchedSession
            ?: throw GeneralSecurityException("Current password/PIN is incorrect")

        return session.use { s ->
            val replacement = buildSlot(
                secret = newSecret,
                role = s.role,
                duressAction = s.duressAction,
                vmk = s.keys.vmk.borrow(),
                kdf = kdf,
                params = params
            )
            val updated = slots.toMutableList()
            updated[targetIndex] = replacement
            serializeHeader(updated)
        }
    }

    fun unlock(
        headerBytes: ByteArray,
        secretBytes: ByteArray,
        kdf: PasswordKdf
    ): UnlockedKeyringSession? {
        if (headerBytes.isEmpty()) return null
        val slots = parseHeader(headerBytes)
        for (slot in slots) {
            val unlocked = tryUnlockSlot(slot, secretBytes, kdf)
            if (unlocked != null) {
                return unlocked
            }
        }
        return null
    }

    /**
     * Removes the Real slot (index 0) while optionally keeping the Decoy slot if present.
     * Used on Duress Wipe or Panic Wipe.
     */
    fun shredRealSlot(headerBytes: ByteArray, keepDecoy: Boolean): ByteArray {
        if (headerBytes.isEmpty()) return ByteArray(0)
        val slots = parseHeader(headerBytes)
        if (!keepDecoy || slots.size <= 1) {
            return ByteArray(0)
        }
        // Keep only the decoy slot (slots[1])
        return serializeHeader(listOf(slots[1]))
    }

    fun deriveSubKeys(vmk: ByteArray): DerivedVaultKeys {
        require(vmk.size == VMK_SIZE) { "VMK must be 32 bytes" }
        val emptySalt = ByteArray(0)
        val sqlCipherRaw = hkdfSha512(vmk, emptySalt, "ys-v1-sqlcipher".toByteArray(Charsets.UTF_8), 32)
        val sqlCipherHex = try {
            // SQLCipher raw hex key literal: x'<64 hex chars>'
            ("x'" + sqlCipherRaw.toHexString() + "'").toByteArray(Charsets.US_ASCII)
        } finally {
            Arrays.fill(sqlCipherRaw, 0.toByte())
        }
        val fileWrap = hkdfSha512(vmk, emptySalt, "ys-v1-file-wrap".toByteArray(Charsets.UTF_8), 32)
        val backupId = hkdfSha512(vmk, emptySalt, "ys-v1-backup-id".toByteArray(Charsets.UTF_8), 32)
        val blindIndex = hkdfSha512(vmk, emptySalt, "ys-v1-blind-index".toByteArray(Charsets.UTF_8), 32)

        return DerivedVaultKeys(
            vmk = SensitiveBytes(vmk.copyOf()),
            sqlCipherHexKey = SensitiveBytes(sqlCipherHex),
            fileWrapKey = SensitiveBytes(fileWrap),
            backupIdentityKey = SensitiveBytes(backupId),
            blindIndexKey = SensitiveBytes(blindIndex)
        )
    }

    private fun buildSlot(
        secret: ByteArray,
        role: VaultProfileRole,
        duressAction: DuressAction,
        vmk: ByteArray,
        kdf: PasswordKdf,
        params: Argon2Params
    ): EncryptedKeySlot {
        val slotId = CryptoProvider.randomBytes(SLOT_ID_SIZE)
        val salt = CryptoProvider.randomBytes(SALT_SIZE)
        val kek = kdf.deriveKey(secret, salt, params)

        return try {
            HybridKem.generateKeyPair().use { pqPair ->
                val serializedPriv = pqPair.privateKey.serialize()
                val encryptedPriv = try {
                    AeadCipher.encrypt(
                        key = kek,
                        plaintext = serializedPriv,
                        aad = slotId + "priv".toByteArray(Charsets.UTF_8)
                    )
                } finally {
                    Arrays.fill(serializedPriv, 0.toByte())
                }

                val encapResult = HybridKem.encapsulate(pqPair.publicKey)
                val payload = ByteArray(2 + vmk.size)
                payload[0] = role.code
                payload[1] = duressAction.code
                System.arraycopy(vmk, 0, payload, 2, vmk.size)

                val encryptedPayload = encapResult.sharedSecret.use { hybridKey ->
                    try {
                        AeadCipher.encrypt(
                            key = hybridKey.borrow(),
                            plaintext = payload,
                            aad = slotId + "payload".toByteArray(Charsets.UTF_8)
                        )
                    } finally {
                        Arrays.fill(payload, 0.toByte())
                    }
                }

                EncryptedKeySlot(
                    slotId = slotId,
                    salt = salt,
                    argon2Params = params,
                    pqPublicKey = pqPair.publicKey,
                    encryptedPqPrivateKey = encryptedPriv,
                    hybridEncapsulation = encapResult.encapsulation,
                    encryptedSlotPayload = encryptedPayload
                )
            }
        } finally {
            Arrays.fill(kek, 0.toByte())
        }
    }

    private fun tryUnlockSlot(
        slot: EncryptedKeySlot,
        secret: ByteArray,
        kdf: PasswordKdf
    ): UnlockedKeyringSession? {
        val kek = kdf.deriveKey(secret, slot.salt, slot.argon2Params)
        val serializedPriv: ByteArray = try {
            AeadCipher.decrypt(
                key = kek,
                ivAndCiphertext = slot.encryptedPqPrivateKey,
                aad = slot.slotId + "priv".toByteArray(Charsets.UTF_8)
            )
        } catch (_: GeneralSecurityException) {
            Arrays.fill(kek, 0.toByte())
            return null
        } finally {
            Arrays.fill(kek, 0.toByte())
        }

        val pqPriv = try {
            HybridPrivateKey.deserialize(serializedPriv)
        } finally {
            Arrays.fill(serializedPriv, 0.toByte())
        }

        return try {
            val payload = HybridKem.decapsulate(pqPriv, slot.pqPublicKey, slot.hybridEncapsulation).use { hybridKey ->
                AeadCipher.decrypt(
                    key = hybridKey.borrow(),
                    ivAndCiphertext = slot.encryptedSlotPayload,
                    aad = slot.slotId + "payload".toByteArray(Charsets.UTF_8)
                )
            }
            try {
                require(payload.size == 2 + VMK_SIZE) { "Invalid slot payload size" }
                val role = VaultProfileRole.fromCode(payload[0])
                val duressAction = DuressAction.fromCode(payload[1])
                val vmk = payload.copyOfRange(2, payload.size)
                val derived = try {
                    deriveSubKeys(vmk)
                } finally {
                    Arrays.fill(vmk, 0.toByte())
                }
                UnlockedKeyringSession(
                    role = role,
                    duressAction = duressAction,
                    keys = derived,
                    pqPublicKey = slot.pqPublicKey,
                    pqPrivateKey = pqPriv
                )
            } finally {
                Arrays.fill(payload, 0.toByte())
            }
        } catch (t: Throwable) {
            pqPriv.close()
            if (t is GeneralSecurityException) null else throw t
        }
    }

    private fun serializeHeader(slots: List<EncryptedKeySlot>): ByteArray {
        val baos = ByteArrayOutputStream()
        DataOutputStream(baos).use { out ->
            out.write(MAGIC)
            out.writeByte(VERSION.toInt())
            out.writeByte(slots.size)
            for (slot in slots) {
                val rawSlot = serializeSlotUnpadded(slot)
                require(rawSlot.size + 4 <= SLOT_FIXED_SIZE) {
                    "Slot size ${rawSlot.size} exceeds fixed container $SLOT_FIXED_SIZE"
                }
                val padded = CryptoProvider.randomBytes(SLOT_FIXED_SIZE)
                ByteArrayOutputStream().use { slotStream ->
                    DataOutputStream(slotStream).use { sOut ->
                        sOut.writeInt(rawSlot.size)
                        sOut.write(rawSlot)
                    }
                    val frame = slotStream.toByteArray()
                    System.arraycopy(frame, 0, padded, 0, frame.size)
                }
                out.write(padded)
            }
        }
        return baos.toByteArray()
    }

    private fun serializeSlotUnpadded(slot: EncryptedKeySlot): ByteArray {
        val baos = ByteArrayOutputStream()
        DataOutputStream(baos).use { out ->
            out.write(slot.slotId)
            out.write(slot.salt)
            out.writeInt(slot.argon2Params.memoryKiB)
            out.writeInt(slot.argon2Params.iterations)
            out.writeInt(slot.argon2Params.parallelism)
            out.writeInt(slot.argon2Params.outputLen)

            val pubBytes = slot.pqPublicKey.serialize()
            out.writeInt(pubBytes.size)
            out.write(pubBytes)

            out.writeInt(slot.encryptedPqPrivateKey.size)
            out.write(slot.encryptedPqPrivateKey)

            val encapBytes = slot.hybridEncapsulation.serialize()
            out.writeInt(encapBytes.size)
            out.write(encapBytes)

            out.writeInt(slot.encryptedSlotPayload.size)
            out.write(slot.encryptedSlotPayload)
        }
        return baos.toByteArray()
    }

    private fun parseHeader(headerBytes: ByteArray): List<EncryptedKeySlot> {
        DataInputStream(ByteArrayInputStream(headerBytes)).use { input ->
            val magic = ByteArray(MAGIC.size).also { input.readFully(it) }
            if (!magic.contentEquals(MAGIC)) {
                throw GeneralSecurityException("Invalid keyring magic")
            }
            val version = input.readByte()
            if (version != VERSION) {
                throw GeneralSecurityException("Unsupported keyring version: $version")
            }
            val slotCount = input.readUnsignedByte()
            if (slotCount > 8) {
                throw GeneralSecurityException("Unexpected slot count: $slotCount")
            }
            val slots = ArrayList<EncryptedKeySlot>(slotCount)
            repeat(slotCount) {
                val fixed = ByteArray(SLOT_FIXED_SIZE).also { input.readFully(it) }
                DataInputStream(ByteArrayInputStream(fixed)).use { sIn ->
                    val rawLen = sIn.readInt()
                    require(rawLen in 64..(SLOT_FIXED_SIZE - 4)) { "Corrupt slot length: $rawLen" }
                    val raw = ByteArray(rawLen).also { sIn.readFully(it) }
                    slots.add(deserializeSlotUnpadded(raw))
                }
            }
            return slots
        }
    }

    private fun deserializeSlotUnpadded(raw: ByteArray): EncryptedKeySlot {
        DataInputStream(ByteArrayInputStream(raw)).use { input ->
            val slotId = ByteArray(SLOT_ID_SIZE).also { input.readFully(it) }
            val salt = ByteArray(SALT_SIZE).also { input.readFully(it) }
            val params = Argon2Params(
                memoryKiB = input.readInt(),
                iterations = input.readInt(),
                parallelism = input.readInt(),
                outputLen = input.readInt()
            )
            val pubLen = input.readInt()
            val pubBytes = ByteArray(pubLen).also { input.readFully(it) }
            val encPrivLen = input.readInt()
            val encPriv = ByteArray(encPrivLen).also { input.readFully(it) }
            val encapLen = input.readInt()
            val encapBytes = ByteArray(encapLen).also { input.readFully(it) }
            val payloadLen = input.readInt()
            val payload = ByteArray(payloadLen).also { input.readFully(it) }

            return EncryptedKeySlot(
                slotId = slotId,
                salt = salt,
                argon2Params = params,
                pqPublicKey = HybridPublicKey.deserialize(pubBytes),
                encryptedPqPrivateKey = encPriv,
                hybridEncapsulation = HybridEncapsulation.deserialize(encapBytes),
                encryptedSlotPayload = payload
            )
        }
    }
}
