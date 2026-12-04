package com.yoursecrets.security

import android.content.Context
import com.yoursecrets.crypto.VaultKeyring
import com.yoursecrets.data.files.EncryptedFileStore
import java.io.File

/**
 * Cryptographically shreds the Real vault (keyring slot, SQLCipher DB + WAL/SHM, file blobs,
 * blind index, and Keystore biometric key) in milliseconds.
 */
class PanicWiper(
    private val context: Context,
    private val biometricKeyManager: BiometricKeyManager,
    private val drawerBlindIndex: DrawerBlindIndex,
    private val bruteForceGuard: BruteForceGuard,
    private val securityPreferences: SecurityPreferences
) {
    private val headerFile = File(context.filesDir, "vault_header.bin")

    fun wipeRealVault(keepDecoy: Boolean) {
        biometricKeyManager.invalidate()

        if (headerFile.exists()) {
            val existing = headerFile.readBytes()
            val updated = VaultKeyring.shredRealSlot(existing, keepDecoy = keepDecoy)
            if (updated.isEmpty()) {
                EncryptedFileStore.secureDeleteFile(headerFile)
            } else {
                headerFile.writeBytes(updated)
            }
        }

        val dbNames = listOf("vault_r.db", "vault_r.db-wal", "vault_r.db-shm", "vault_r.db-journal")
        for (name in dbNames) {
            EncryptedFileStore.secureDeleteFile(context.getDatabasePath(name))
        }

        EncryptedFileStore(File(context.filesDir, "blobs_r")).wipeAllBlobs()

        if (!keepDecoy) {
            val decoyDbNames = listOf("vault_d.db", "vault_d.db-wal", "vault_d.db-shm", "vault_d.db-journal")
            for (name in decoyDbNames) {
                EncryptedFileStore.secureDeleteFile(context.getDatabasePath(name))
            }
            EncryptedFileStore(File(context.filesDir, "blobs_d")).wipeAllBlobs()
            securityPreferences.resetSecurityDefaults()
        } else {
            securityPreferences.setBiometricEnabled(false)
        }

        drawerBlindIndex.clear()
        bruteForceGuard.reset()
    }
}
