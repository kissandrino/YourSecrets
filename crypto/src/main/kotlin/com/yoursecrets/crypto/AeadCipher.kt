package com.yoursecrets.crypto

import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Authenticated AES-256-GCM cipher with 12-byte random IV and 128-bit authentication tag.
 */
object AeadCipher {
    const val KEY_SIZE_BYTES = 32
    const val IV_SIZE_BYTES = 12
    const val TAG_SIZE_BITS = 128

    fun encrypt(
        key: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray = ByteArray(0)
    ): ByteArray {
        require(key.size == KEY_SIZE_BYTES) { "Expected 256-bit key, got ${key.size * 8} bits" }
        val iv = CryptoProvider.randomBytes(IV_SIZE_BYTES)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_SIZE_BITS, iv))
        if (aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        val ciphertext = cipher.doFinal(plaintext)
        return ByteArray(IV_SIZE_BYTES + ciphertext.size).also { out ->
            System.arraycopy(iv, 0, out, 0, IV_SIZE_BYTES)
            System.arraycopy(ciphertext, 0, out, IV_SIZE_BYTES, ciphertext.size)
        }
    }

    fun decrypt(
        key: ByteArray,
        ivAndCiphertext: ByteArray,
        aad: ByteArray = ByteArray(0)
    ): ByteArray {
        require(key.size == KEY_SIZE_BYTES) { "Expected 256-bit key, got ${key.size * 8} bits" }
        require(ivAndCiphertext.size >= IV_SIZE_BYTES + 16) { "Ciphertext truncated" }
        val iv = ivAndCiphertext.copyOfRange(0, IV_SIZE_BYTES)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_SIZE_BITS, iv))
        if (aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        return cipher.doFinal(ivAndCiphertext, IV_SIZE_BYTES, ivAndCiphertext.size - IV_SIZE_BYTES)
    }

    fun encryptWithNonce(
        key: ByteArray,
        nonce12: ByteArray,
        plaintext: ByteArray,
        plaintextLen: Int = plaintext.size,
        aad: ByteArray
    ): ByteArray {
        require(key.size == KEY_SIZE_BYTES) { "Expected 256-bit key" }
        require(nonce12.size == IV_SIZE_BYTES) { "Expected 12-byte nonce" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_SIZE_BITS, nonce12))
        if (aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        return cipher.doFinal(plaintext, 0, plaintextLen)
    }

    fun decryptWithNonce(
        key: ByteArray,
        nonce12: ByteArray,
        ciphertextAndTag: ByteArray,
        aad: ByteArray
    ): ByteArray {
        require(key.size == KEY_SIZE_BYTES) { "Expected 256-bit key" }
        require(nonce12.size == IV_SIZE_BYTES) { "Expected 12-byte nonce" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_SIZE_BITS, nonce12))
        if (aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        return cipher.doFinal(ciphertextAndTag)
    }
}
