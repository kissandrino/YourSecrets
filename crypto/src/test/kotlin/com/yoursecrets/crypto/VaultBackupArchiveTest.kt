package com.yoursecrets.crypto

import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.GeneralSecurityException
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class VaultBackupArchiveTest {

    private val testParams = Argon2Params(memoryKiB = 1024, iterations = 1, parallelism = 1, outputLen = 32)

    @Test
    fun `passphrase plus hybrid PQ backup round-trip and wrong passphrase rejection`() {
        val payload1 = "secret note json".toByteArray()
        val payload2 = CryptoProvider.randomBytes(120_000)
        val entries = listOf(
            BackupEntrySource("manifest.json", payload1.size.toLong()) { ByteArrayInputStream(payload1) },
            BackupEntrySource("blobs/test.bin", payload2.size.toLong()) { ByteArrayInputStream(payload2) }
        )

        val out = ByteArrayOutputStream()
        val pass = "correct-horse-battery-staple".toByteArray()
        VaultBackupArchive.exportWithPassphrase(pass, entries, out, BcArgon2idKdf, testParams)
        val archiveBytes = out.toByteArray()

        assertEquals(
            VaultBackupArchive.MODE_PASSPHRASE_HYBRID_PQ,
            VaultBackupArchive.readArchiveMode(ByteArrayInputStream(archiveBytes))
        )

        val restored = mutableMapOf<String, ByteArray>()
        VaultBackupArchive.importWithPassphrase(
            ByteArrayInputStream(archiveBytes),
            pass,
            BcArgon2idKdf
        ) { name, stream, _ ->
            restored[name] = stream.readBytes()
        }

        assertContentEquals(payload1, restored["manifest.json"])
        assertContentEquals(payload2, restored["blobs/test.bin"])

        assertFailsWith<GeneralSecurityException> {
            VaultBackupArchive.importWithPassphrase(
                ByteArrayInputStream(archiveBytes),
                "wrong-pass".toByteArray(),
                BcArgon2idKdf
            ) { _, _, _ -> }
        }
    }

    @Test
    fun `recipient PQ public key backup round-trip and wrong private key rejection`() {
        HybridKem.generateKeyPair().use { recipientKp ->
            HybridKem.generateKeyPair().use { wrongKp ->
                val data = CryptoProvider.randomBytes(75_000)
                val out = ByteArrayOutputStream()
                VaultBackupArchive.exportForPublicKey(
                    recipientKp.publicKey,
                    listOf(BackupEntrySource("vault.db", data.size.toLong()) { ByteArrayInputStream(data) }),
                    out
                )
                val archiveBytes = out.toByteArray()

                assertEquals(
                    VaultBackupArchive.MODE_RECIPIENT_PQ_PUBLIC_KEY,
                    VaultBackupArchive.readArchiveMode(ByteArrayInputStream(archiveBytes))
                )

                val restored = mutableMapOf<String, ByteArray>()
                VaultBackupArchive.importWithPrivateKey(
                    ByteArrayInputStream(archiveBytes),
                    recipientKp.publicKey,
                    recipientKp.privateKey
                ) { name, stream, _ ->
                    restored[name] = stream.readBytes()
                }
                assertContentEquals(data, restored["vault.db"])

                assertFailsWith<GeneralSecurityException> {
                    VaultBackupArchive.importWithPrivateKey(
                        ByteArrayInputStream(archiveBytes),
                        wrongKp.publicKey,
                        wrongKp.privateKey
                    ) { _, _, _ -> }
                }
            }
        }
    }
}
