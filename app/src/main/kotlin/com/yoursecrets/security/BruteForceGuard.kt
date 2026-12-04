package com.yoursecrets.security

import android.content.Context
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.yoursecrets.crypto.constantTimeEquals
import com.yoursecrets.data.files.EncryptedFileStore
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

data class FailureRecordResult(
    val failedAttempts: Int,
    val cooldownMillis: Long,
    val shouldPanicWipe: Boolean
)

/**
 * Tracks failed unlock attempts with exponential backoff and Keystore-HMAC tamper detection.
 */
class BruteForceGuard(context: Context) {
    private val stateFile = File(context.filesDir, "bf_guard.bin")

    @Synchronized
    fun getRemainingCooldownMillis(): Long {
        val state = readState() ?: return 0L
        val now = SystemClock.elapsedRealtime()
        // If device rebooted (elapsedRealtime < stored target - max cooldown), treat remaining cautiously
        if (state.lockoutUntilElapsedMs <= now) return 0L
        return minOf(state.lockoutUntilElapsedMs - now, 120_000L)
    }

    @Synchronized
    fun getFailedAttempts(): Int = readState()?.failedAttempts ?: 0

    @Synchronized
    fun recordFailure(panicThreshold: Int): FailureRecordResult {
        val current = readState()?.failedAttempts ?: 0
        val next = current + 1
        val cooldown = computeCooldownMillis(next)
        val until = if (cooldown > 0L) SystemClock.elapsedRealtime() + cooldown else 0L
        writeState(next, until)
        return FailureRecordResult(
            failedAttempts = next,
            cooldownMillis = cooldown,
            shouldPanicWipe = shouldTriggerPanicWipe(next, panicThreshold)
        )
    }

    @Synchronized
    fun reset() {
        EncryptedFileStore.secureDeleteFile(stateFile)
    }

    private fun readState(): GuardState? {
        if (!stateFile.exists()) return null
        return try {
            FileInputStream(stateFile).use { inStream ->
                DataInputStream(inStream).use { dIn ->
                    val attempts = dIn.readInt()
                    val until = dIn.readLong()
                    val macLen = dIn.readInt()
                    if (macLen !in 16..64) return GuardState(7, SystemClock.elapsedRealtime() + 120_000L)
                    val macBytes = ByteArray(macLen).also { dIn.readFully(it) }
                    val expected = computeMac(attempts, until)
                    if (!constantTimeEquals(macBytes, expected)) {
                        // Tampering detected -> enforce maximum cooldown
                        GuardState(7, SystemClock.elapsedRealtime() + 120_000L)
                    } else {
                        GuardState(attempts, until)
                    }
                }
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun writeState(attempts: Int, until: Long) {
        val mac = computeMac(attempts, until)
        FileOutputStream(stateFile).use { out ->
            DataOutputStream(out).use { dOut ->
                dOut.writeInt(attempts)
                dOut.writeLong(until)
                dOut.writeInt(mac.size)
                dOut.write(mac)
            }
        }
    }

    private fun computeMac(attempts: Int, until: Long): ByteArray {
        val key = getOrCreateHmacKey()
        val payload = ByteBuffer.allocate(12).putInt(attempts).putLong(until).array()
        return Mac.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256).run {
            init(key)
            doFinal(payload)
        }
    }

    private fun getOrCreateHmacKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (ks.getKey(HMAC_ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, ANDROID_KEYSTORE)
        gen.init(
            KeyGenParameterSpec.Builder(HMAC_ALIAS, KeyProperties.PURPOSE_SIGN)
                .setKeySize(256)
                .build()
        )
        return gen.generateKey()
    }

    private data class GuardState(val failedAttempts: Int, val lockoutUntilElapsedMs: Long)

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val HMAC_ALIAS = "yoursecrets_guard_hmac_v1"

        fun computeCooldownMillis(failedAttempts: Int): Long = when {
            failedAttempts < 3 -> 0L
            failedAttempts < 5 -> 5_000L
            failedAttempts < 7 -> 30_000L
            else -> 120_000L
        }

        fun shouldTriggerPanicWipe(failedAttempts: Int, threshold: Int): Boolean =
            threshold > 0 && failedAttempts >= threshold
    }
}
