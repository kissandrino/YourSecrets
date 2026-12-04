package com.yoursecrets.crypto

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters

data class Argon2Params(
    val memoryKiB: Int = 65536,
    val iterations: Int = 3,
    val parallelism: Int = 2,
    val outputLen: Int = 32
) {
    init {
        require(memoryKiB >= 8) { "memoryKiB must be >= 8" }
        require(iterations >= 1) { "iterations must be >= 1" }
        require(parallelism >= 1) { "parallelism must be >= 1" }
        require(outputLen >= 16) { "outputLen must be >= 16" }
    }
}

interface PasswordKdf {
    fun deriveKey(password: ByteArray, salt: ByteArray, params: Argon2Params): ByteArray
}

/**
 * Pure JVM RFC 9106 Argon2id implementation backed by Bouncy Castle.
 * Used for JVM unit tests and as a deterministic fallback when native JNI is unavailable.
 */
object BcArgon2idKdf : PasswordKdf {
    override fun deriveKey(password: ByteArray, salt: ByteArray, params: Argon2Params): ByteArray {
        require(salt.size >= 8) { "Salt must be at least 8 bytes" }
        val argon2Params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withMemoryAsKB(params.memoryKiB)
            .withIterations(params.iterations)
            .withParallelism(params.parallelism)
            .withSalt(salt)
            .build()

        val generator = Argon2BytesGenerator()
        generator.init(argon2Params)
        val output = ByteArray(params.outputLen)
        generator.generateBytes(password, output, 0, output.size)
        return output
    }
}
