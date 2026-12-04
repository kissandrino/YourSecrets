package com.yoursecrets.crypto

import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.SecureRandom

/**
 * Provides an isolated [BouncyCastleProvider] instance without mutating the global JVM/Android
 * security provider table, preventing conflicts with Android's legacy system "BC" provider.
 */
object CryptoProvider {
    val bcProvider: BouncyCastleProvider = BouncyCastleProvider()
    val secureRandom: SecureRandom = SecureRandom()

    fun randomBytes(length: Int): ByteArray {
        require(length >= 0) { "Length must be non-negative" }
        return ByteArray(length).also { secureRandom.nextBytes(it) }
    }
}
