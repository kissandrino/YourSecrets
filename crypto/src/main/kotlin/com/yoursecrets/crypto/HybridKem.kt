package com.yoursecrets.crypto

import org.bouncycastle.jcajce.SecretKeyWithEncapsulation
import org.bouncycastle.jcajce.spec.KEMExtractSpec
import org.bouncycastle.jcajce.spec.KEMGenerateSpec
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Arrays
import javax.crypto.KeyAgreement
import javax.crypto.KeyGenerator

data class HybridPublicKey(
    val mlKemPub: ByteArray,
    val x25519Pub: ByteArray
) {
    fun serialize(): ByteArray {
        val baos = ByteArrayOutputStream()
        DataOutputStream(baos).use { out ->
            out.writeInt(mlKemPub.size)
            out.write(mlKemPub)
            out.writeInt(x25519Pub.size)
            out.write(x25519Pub)
        }
        return baos.toByteArray()
    }

    fun fingerprint(full: Boolean = false): String {
        val digest = sha256(mlKemPub, x25519Pub)
        val slice = if (full) digest else digest.copyOf(16)
        return slice.joinToString(":") { "%02X".format(it) }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is HybridPublicKey) return false
        return mlKemPub.contentEquals(other.mlKemPub) && x25519Pub.contentEquals(other.x25519Pub)
    }

    override fun hashCode(): Int = 31 * mlKemPub.contentHashCode() + x25519Pub.contentHashCode()

    companion object {
        fun deserialize(bytes: ByteArray): HybridPublicKey {
            DataInputStream(ByteArrayInputStream(bytes)).use { input ->
                val mlKemLen = input.readInt()
                require(mlKemLen in 1..65536) { "Invalid ML-KEM public key length: $mlKemLen" }
                val mlKem = ByteArray(mlKemLen).also { input.readFully(it) }
                val xLen = input.readInt()
                require(xLen in 1..1024) { "Invalid X25519 public key length: $xLen" }
                val x25519 = ByteArray(xLen).also { input.readFully(it) }
                return HybridPublicKey(mlKem, x25519)
            }
        }
    }
}

class HybridPrivateKey(
    private val mlKemPriv: ByteArray,
    private val x25519Priv: ByteArray
) : Closeable {
    @Volatile
    private var closed = false

    fun borrowMlKemPriv(): ByteArray {
        check(!closed) { "HybridPrivateKey is closed" }
        return mlKemPriv
    }

    fun borrowX25519Priv(): ByteArray {
        check(!closed) { "HybridPrivateKey is closed" }
        return x25519Priv
    }

    fun serialize(): ByteArray {
        check(!closed) { "HybridPrivateKey is closed" }
        val baos = ByteArrayOutputStream()
        DataOutputStream(baos).use { out ->
            out.writeInt(mlKemPriv.size)
            out.write(mlKemPriv)
            out.writeInt(x25519Priv.size)
            out.write(x25519Priv)
        }
        return baos.toByteArray()
    }

    override fun close() {
        if (!closed) {
            closed = true
            Arrays.fill(mlKemPriv, 0.toByte())
            Arrays.fill(x25519Priv, 0.toByte())
        }
    }

    companion object {
        fun deserialize(bytes: ByteArray): HybridPrivateKey {
            DataInputStream(ByteArrayInputStream(bytes)).use { input ->
                val mlKemLen = input.readInt()
                require(mlKemLen in 1..65536) { "Invalid ML-KEM private key length: $mlKemLen" }
                val mlKem = ByteArray(mlKemLen).also { input.readFully(it) }
                val xLen = input.readInt()
                require(xLen in 1..1024) { "Invalid X25519 private key length: $xLen" }
                val x25519 = ByteArray(xLen).also { input.readFully(it) }
                return HybridPrivateKey(mlKem, x25519)
            }
        }
    }
}

class HybridKeyPair(
    val publicKey: HybridPublicKey,
    val privateKey: HybridPrivateKey
) : Closeable {
    override fun close() = privateKey.close()
}

data class HybridEncapsulation(
    val mlKemCiphertext: ByteArray,
    val ephemeralX25519Pub: ByteArray
) {
    fun serialize(): ByteArray {
        val baos = ByteArrayOutputStream()
        DataOutputStream(baos).use { out ->
            out.writeInt(mlKemCiphertext.size)
            out.write(mlKemCiphertext)
            out.writeInt(ephemeralX25519Pub.size)
            out.write(ephemeralX25519Pub)
        }
        return baos.toByteArray()
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is HybridEncapsulation) return false
        return mlKemCiphertext.contentEquals(other.mlKemCiphertext) &&
            ephemeralX25519Pub.contentEquals(other.ephemeralX25519Pub)
    }

    override fun hashCode(): Int =
        31 * mlKemCiphertext.contentHashCode() + ephemeralX25519Pub.contentHashCode()

    companion object {
        fun deserialize(bytes: ByteArray): HybridEncapsulation {
            DataInputStream(ByteArrayInputStream(bytes)).use { input ->
                val ctLen = input.readInt()
                require(ctLen in 1..65536) { "Invalid ML-KEM ciphertext length: $ctLen" }
                val ct = ByteArray(ctLen).also { input.readFully(it) }
                val ephLen = input.readInt()
                require(ephLen in 1..1024) { "Invalid X25519 ephemeral key length: $ephLen" }
                val eph = ByteArray(ephLen).also { input.readFully(it) }
                return HybridEncapsulation(ct, eph)
            }
        }
    }
}

data class HybridEncapResult(
    val sharedSecret: SensitiveBytes,
    val encapsulation: HybridEncapsulation
)

/**
 * Hybrid Post-Quantum Key Encapsulation Mechanism combining:
 * - NIST FIPS 203 ML-KEM-1024 (lattice post-quantum)
 * - X25519 ECDH (classical elliptic curve)
 *
 * The two independent shared secrets and full transcript context are combined via HKDF-SHA-512
 * so security holds as long as *either* ML-KEM-1024 or X25519 remains unbroken.
 */
object HybridKem {
    private val DOMAIN_INFO =
        "YourSecrets-v1-HybridKEM-MLKEM1024-X25519".toByteArray(Charsets.UTF_8)

    fun generateKeyPair(): HybridKeyPair {
        val provider = CryptoProvider.bcProvider
        val rng = CryptoProvider.secureRandom

        val mlKemGen = KeyPairGenerator.getInstance("ML-KEM", provider)
        mlKemGen.initialize(MLKEMParameterSpec.ml_kem_1024, rng)
        val mlKemKp = mlKemGen.generateKeyPair()

        val xGen = KeyPairGenerator.getInstance("X25519", provider)
        xGen.initialize(255, rng)
        val xKp = xGen.generateKeyPair()

        val pub = HybridPublicKey(
            mlKemPub = mlKemKp.public.encoded,
            x25519Pub = xKp.public.encoded
        )
        val priv = HybridPrivateKey(
            mlKemPriv = mlKemKp.private.encoded,
            x25519Priv = xKp.private.encoded
        )
        return HybridKeyPair(pub, priv)
    }

    fun encapsulate(recipientPublicKey: HybridPublicKey): HybridEncapResult {
        val provider = CryptoProvider.bcProvider
        val rng = CryptoProvider.secureRandom

        val mlKemPubKey = KeyFactory.getInstance("ML-KEM", provider)
            .generatePublic(X509EncodedKeySpec(recipientPublicKey.mlKemPub))
        val kemGen = KeyGenerator.getInstance("ML-KEM", provider)
        kemGen.init(KEMGenerateSpec(mlKemPubKey, "AES"), rng)
        val mlKemEncap = kemGen.generateKey() as SecretKeyWithEncapsulation
        val mlKemCt = mlKemEncap.encapsulation
        val mlKemSecret = mlKemEncap.encoded

        val xGen = KeyPairGenerator.getInstance("X25519", provider)
        xGen.initialize(255, rng)
        val ephXKp = xGen.generateKeyPair()
        val ephXPubBytes = ephXKp.public.encoded

        val recipientXPubKey = KeyFactory.getInstance("X25519", provider)
            .generatePublic(X509EncodedKeySpec(recipientPublicKey.x25519Pub))
        val agreement = KeyAgreement.getInstance("X25519", provider)
        agreement.init(ephXKp.private)
        agreement.doPhase(recipientXPubKey, true)
        val xSecret = agreement.generateSecret()

        val ikm = ByteArray(mlKemSecret.size + xSecret.size)
        val salt = ByteArray(mlKemCt.size + ephXPubBytes.size + recipientPublicKey.x25519Pub.size)
        return try {
            System.arraycopy(mlKemSecret, 0, ikm, 0, mlKemSecret.size)
            System.arraycopy(xSecret, 0, ikm, mlKemSecret.size, xSecret.size)

            var offset = 0
            System.arraycopy(mlKemCt, 0, salt, offset, mlKemCt.size)
            offset += mlKemCt.size
            System.arraycopy(ephXPubBytes, 0, salt, offset, ephXPubBytes.size)
            offset += ephXPubBytes.size
            System.arraycopy(recipientPublicKey.x25519Pub, 0, salt, offset, recipientPublicKey.x25519Pub.size)

            val combined = hkdfSha512(ikm = ikm, salt = salt, info = DOMAIN_INFO, length = 32)
            HybridEncapResult(
                sharedSecret = SensitiveBytes(combined),
                encapsulation = HybridEncapsulation(mlKemCt, ephXPubBytes)
            )
        } finally {
            Arrays.fill(mlKemSecret, 0.toByte())
            Arrays.fill(xSecret, 0.toByte())
            Arrays.fill(ikm, 0.toByte())
        }
    }

    fun decapsulate(
        privateKey: HybridPrivateKey,
        publicKey: HybridPublicKey,
        encapsulation: HybridEncapsulation
    ): SensitiveBytes {
        val provider = CryptoProvider.bcProvider

        val mlKemPrivKey = KeyFactory.getInstance("ML-KEM", provider)
            .generatePrivate(PKCS8EncodedKeySpec(privateKey.borrowMlKemPriv()))
        val kemGen = KeyGenerator.getInstance("ML-KEM", provider)
        kemGen.init(KEMExtractSpec(mlKemPrivKey, encapsulation.mlKemCiphertext, "AES"))
        val extracted = kemGen.generateKey() as SecretKeyWithEncapsulation
        val mlKemSecret = extracted.encoded

        val xPrivKey = KeyFactory.getInstance("X25519", provider)
            .generatePrivate(PKCS8EncodedKeySpec(privateKey.borrowX25519Priv()))
        val ephXPubKey = KeyFactory.getInstance("X25519", provider)
            .generatePublic(X509EncodedKeySpec(encapsulation.ephemeralX25519Pub))
        val agreement = KeyAgreement.getInstance("X25519", provider)
        agreement.init(xPrivKey)
        agreement.doPhase(ephXPubKey, true)
        val xSecret = agreement.generateSecret()

        val ikm = ByteArray(mlKemSecret.size + xSecret.size)
        val salt = ByteArray(
            encapsulation.mlKemCiphertext.size +
                encapsulation.ephemeralX25519Pub.size +
                publicKey.x25519Pub.size
        )
        return try {
            System.arraycopy(mlKemSecret, 0, ikm, 0, mlKemSecret.size)
            System.arraycopy(xSecret, 0, ikm, mlKemSecret.size, xSecret.size)

            var offset = 0
            System.arraycopy(encapsulation.mlKemCiphertext, 0, salt, offset, encapsulation.mlKemCiphertext.size)
            offset += encapsulation.mlKemCiphertext.size
            System.arraycopy(encapsulation.ephemeralX25519Pub, 0, salt, offset, encapsulation.ephemeralX25519Pub.size)
            offset += encapsulation.ephemeralX25519Pub.size
            System.arraycopy(publicKey.x25519Pub, 0, salt, offset, publicKey.x25519Pub.size)

            SensitiveBytes(hkdfSha512(ikm = ikm, salt = salt, info = DOMAIN_INFO, length = 32))
        } finally {
            Arrays.fill(mlKemSecret, 0.toByte())
            Arrays.fill(xSecret, 0.toByte())
            Arrays.fill(ikm, 0.toByte())
        }
    }
}
