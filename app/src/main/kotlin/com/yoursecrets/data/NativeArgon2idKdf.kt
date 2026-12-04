package com.yoursecrets.data

import android.content.Context
import com.lambdapioneer.argon2kt.Argon2Kt
import com.lambdapioneer.argon2kt.Argon2Mode
import com.yoursecrets.crypto.Argon2Params
import com.yoursecrets.crypto.BcArgon2idKdf
import com.yoursecrets.crypto.PasswordKdf

/**
 * Native C Argon2id implementation backed by Argon2Kt JNI (`arm64-v8a` / `x86_64`),
 * falling back cleanly to pure JVM Bouncy Castle Argon2id if native JNI is unavailable.
 */
class NativeArgon2idKdf(context: Context? = null) : PasswordKdf {
    private val argon2Kt: Argon2Kt? by lazy {
        try {
            if (context != null) {
                Argon2Kt()
            } else {
                Argon2Kt()
            }
        } catch (_: Throwable) {
            null
        }
    }

    override fun deriveKey(password: ByteArray, salt: ByteArray, params: Argon2Params): ByteArray {
        val engine = argon2Kt
        if (engine != null) {
            try {
                val result = engine.hash(
                    mode = Argon2Mode.ARGON2_ID,
                    password = password,
                    salt = salt,
                    tCostInIterations = params.iterations,
                    mCostInKibibyte = params.memoryKiB,
                    parallelism = params.parallelism,
                    hashLengthInBytes = params.outputLen
                )
                return result.rawHashAsByteArray()
            } catch (_: UnsatisfiedLinkError) {
                // Fallback below for pure JVM unit tests or unsupported ABIs
            }
        }
        return BcArgon2idKdf.deriveKey(password, salt, params)
    }
}
