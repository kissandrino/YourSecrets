package com.yoursecrets.crypto

import org.junit.Test
import java.security.GeneralSecurityException
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals

class HybridKemTest {

    @Test
    fun `ML-KEM-1024 plus X25519 encapsulate and decapsulate produce identical secret`() {
        HybridKem.generateKeyPair().use { kp ->
            val encapResult = HybridKem.encapsulate(kp.publicKey)
            encapResult.sharedSecret.use { senderSecret ->
                assertEquals(32, senderSecret.size)
                HybridKem.decapsulate(kp.privateKey, kp.publicKey, encapResult.encapsulation).use { receiverSecret ->
                    assertContentEquals(senderSecret.borrow(), receiverSecret.borrow())
                }
            }
        }
    }

    @Test
    fun `tampering ML-KEM ciphertext alters decapsulated shared secret`() {
        HybridKem.generateKeyPair().use { kp ->
            val encapResult = HybridKem.encapsulate(kp.publicKey)
            encapResult.sharedSecret.use { senderSecret ->
                val tamperedCt = encapResult.encapsulation.mlKemCiphertext.copyOf()
                tamperedCt[0] = (tamperedCt[0].toInt() xor 0xFF).toByte()
                val tamperedEncap = encapResult.encapsulation.copy(mlKemCiphertext = tamperedCt)

                // ML-KEM is IND-CCA2 implicit-rejection: decapsulation returns a pseudorandom key
                // that will not match senderSecret (and therefore fails AEAD tag verification).
                HybridKem.decapsulate(kp.privateKey, kp.publicKey, tamperedEncap).use { receiverSecret ->
                    assertNotEquals(
                        senderSecret.borrow().toHexString(),
                        receiverSecret.borrow().toHexString()
                    )
                }
            }
        }
    }

    @Test
    fun `tampering ephemeral X25519 key alters decapsulated shared secret`() {
        HybridKem.generateKeyPair().use { kp ->
            HybridKem.generateKeyPair().use { otherKp ->
                val encapResult = HybridKem.encapsulate(kp.publicKey)
                encapResult.sharedSecret.use { senderSecret ->
                    val tamperedEncap = encapResult.encapsulation.copy(
                        ephemeralX25519Pub = otherKp.publicKey.x25519Pub
                    )
                    HybridKem.decapsulate(kp.privateKey, kp.publicKey, tamperedEncap).use { receiverSecret ->
                        assertNotEquals(
                            senderSecret.borrow().toHexString(),
                            receiverSecret.borrow().toHexString()
                        )
                    }
                }
            }
        }
    }

    @Test
    fun `mismatched recipient public key fails AEAD envelope or produces wrong secret`() {
        HybridKem.generateKeyPair().use { kp1 ->
            HybridKem.generateKeyPair().use { kp2 ->
                val encapResult = HybridKem.encapsulate(kp1.publicKey)
                val ciphertext = encapResult.sharedSecret.use { s ->
                    AeadCipher.encrypt(s.borrow(), "top secret".toByteArray())
                }
                HybridKem.decapsulate(kp2.privateKey, kp2.publicKey, encapResult.encapsulation).use { wrongSecret ->
                    assertFailsWith<GeneralSecurityException> {
                        AeadCipher.decrypt(wrongSecret.borrow(), ciphertext)
                    }
                }
            }
        }
    }

    @Test
    fun `serialization round-trip and fingerprint stability`() {
        HybridKem.generateKeyPair().use { kp ->
            val pubBytes = kp.publicKey.serialize()
            val decodedPub = HybridPublicKey.deserialize(pubBytes)
            assertEquals(kp.publicKey, decodedPub)
            assertEquals(kp.publicKey.fingerprint(full = false), decodedPub.fingerprint(full = false))
            assertEquals(kp.publicKey.fingerprint(full = true), decodedPub.fingerprint(full = true))
        }
    }
}
