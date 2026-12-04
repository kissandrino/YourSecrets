package com.yoursecrets.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import com.yoursecrets.data.files.EncryptedFileStore
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Manages Strong/Class-3 hardware-backed Biometric unlock (StrongBox when available, TEE fallback).
 *
 * Biometrics NEVER derive the vault key directly—instead, the Android Keystore key seals a copy
 * of the Real Vault Master Key (VMK) inside `bio_slot.bin`, which is only unlocked via a live
 * `BiometricPrompt.CryptoObject` after the primary PIN/password has verified at least once since boot.
 */
class BiometricKeyManager(private val context: Context) {

    private val bioSlotFile = File(context.filesDir, "bio_slot.bin")

    @Volatile
    var unlockedWithSecretSinceBoot: Boolean = false
        private set

    fun markSecretVerifiedSinceBoot() {
        unlockedWithSecretSinceBoot = true
    }

    fun isDeviceBiometricAvailable(): Boolean {
        val manager = BiometricManager.from(context)
        return manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    fun isBiometricEnrolledForVault(): Boolean = bioSlotFile.exists() && hasKeystoreKey()

    fun canUseBiometricUnlockNow(): Boolean =
        unlockedWithSecretSinceBoot && isDeviceBiometricAvailable() && isBiometricEnrolledForVault()

    fun createEnrollCipher(): Cipher {
        generateOrReplaceKeystoreKey()
        val key = loadKeystoreKey() ?: throw IllegalStateException("Keystore key creation failed")
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, key)
        }
    }

    fun saveSealedVmk(cipher: Cipher, realVmk: ByteArray) {
        val iv = cipher.iv
        val ct = cipher.doFinal(realVmk)
        FileOutputStream(bioSlotFile).use { out ->
            DataOutputStream(out).use { dOut ->
                dOut.writeInt(iv.size)
                dOut.write(iv)
                dOut.writeInt(ct.size)
                dOut.write(ct)
            }
        }
    }

    fun createUnlockCipher(): Cipher {
        val (iv, _) = readSealedBlob()
        val key = loadKeystoreKey() ?: throw IllegalStateException("Biometric Keystore key missing")
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        }
    }

    fun unsealVmk(cipher: Cipher): ByteArray {
        val (_, ct) = readSealedBlob()
        return cipher.doFinal(ct)
    }

    fun invalidate() {
        unlockedWithSecretSinceBoot = false
        EncryptedFileStore.secureDeleteFile(bioSlotFile)
        try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
        } catch (_: Throwable) {
            // Best-effort Keystore cleanup
        }
    }

    private fun readSealedBlob(): Pair<ByteArray, ByteArray> {
        FileInputStream(bioSlotFile).use { inStream ->
            DataInputStream(inStream).use { dIn ->
                val ivLen = dIn.readInt()
                require(ivLen in 12..32) { "Invalid biometric IV length" }
                val iv = ByteArray(ivLen).also { dIn.readFully(it) }
                val ctLen = dIn.readInt()
                require(ctLen in 32..256) { "Invalid biometric ciphertext length" }
                val ct = ByteArray(ctLen).also { dIn.readFully(it) }
                return iv to ct
            }
        }
    }

    private fun hasKeystoreKey(): Boolean = loadKeystoreKey() != null

    private fun loadKeystoreKey(): SecretKey? {
        return try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            ks.getKey(KEY_ALIAS, null) as? SecretKey
        } catch (_: Throwable) {
            null
        }
    }

    private fun generateOrReplaceKeystoreKey() {
        try {
            generateKey(useStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
        } catch (e: Throwable) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && e is StrongBoxUnavailableException) {
                generateKey(useStrongBox = false)
            } else {
                // Retry once on TEE if StrongBox throws a ProviderException on some OEM devices
                generateKey(useStrongBox = false)
            }
        }
    }

    private fun generateKey(useStrongBox: Boolean) {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && useStrongBox) {
            builder.setIsStrongBoxBacked(true)
        }

        keyGenerator.init(builder.build())
        keyGenerator.generateKey()
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val KEY_ALIAS = "yoursecrets_bio_vmk_v1"
    }
}
