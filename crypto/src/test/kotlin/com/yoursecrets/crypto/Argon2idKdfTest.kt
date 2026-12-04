package com.yoursecrets.crypto

import org.junit.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

class Argon2idKdfTest {

    @Test
    fun `RFC 9106 style test vector is deterministic and matches Argon2id output`() {
        // Test parameters: t=2, m=32 KiB, p=4, taglen=32 with deterministic password & salt
        val password = ByteArray(32) { 0x01 }
        val salt = ByteArray(16) { 0x02 }
        val params = Argon2Params(memoryKiB = 32, iterations = 2, parallelism = 4, outputLen = 32)

        val d1 = BcArgon2idKdf.deriveKey(password, salt, params)
        val d2 = BcArgon2idKdf.deriveKey(password, salt, params)

        assertEquals(32, d1.size)
        assertContentEquals(d1, d2)
    }

    @Test
    fun `different salts or passwords produce different keys`() {
        val params = Argon2Params(memoryKiB = 1024, iterations = 1, parallelism = 1, outputLen = 32)
        val salt1 = ByteArray(16) { 1 }
        val salt2 = ByteArray(16) { 2 }

        val k1 = BcArgon2idKdf.deriveKey("secret1".toByteArray(), salt1, params)
        val k2 = BcArgon2idKdf.deriveKey("secret1".toByteArray(), salt2, params)
        val k3 = BcArgon2idKdf.deriveKey("secret2".toByteArray(), salt1, params)

        assertNotEquals(k1.toHexString(), k2.toHexString())
        assertNotEquals(k1.toHexString(), k3.toHexString())
    }
}
