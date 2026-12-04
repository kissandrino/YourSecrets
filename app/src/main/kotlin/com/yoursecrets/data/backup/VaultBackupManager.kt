package com.yoursecrets.data.backup

import android.content.ContentResolver
import android.net.Uri
import com.yoursecrets.crypto.BackupEntrySource
import com.yoursecrets.crypto.HybridPrivateKey
import com.yoursecrets.crypto.HybridPublicKey
import com.yoursecrets.crypto.PasswordKdf
import com.yoursecrets.crypto.VaultBackupArchive
import com.yoursecrets.data.db.HiddenAppEntity
import com.yoursecrets.data.db.SecretNoteEntity
import com.yoursecrets.data.db.VaultDatabase
import com.yoursecrets.data.db.VaultFileEntity
import com.yoursecrets.data.files.EncryptedFileStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.util.UUID

/**
 * Exports and imports `.ysvault` Post-Quantum encrypted backups via Android SAF.
 * Note: Blobs are streamed decrypted into the outer ChunkedAeadStream (no plaintext touches disk)
 * and re-encrypted cleanly upon import using the target vault's active `fileWrapKey`.
 */
class VaultBackupManager(
    private val cacheDir: File,
    private val kdf: PasswordKdf
) {
    suspend fun exportToUri(
        resolver: ContentResolver,
        destUri: Uri,
        db: VaultDatabase,
        fileStore: EncryptedFileStore,
        fileWrapKey: ByteArray,
        passphrase: ByteArray?,
        recipientPublicKey: HybridPublicKey?
    ): Int = withContext(Dispatchers.IO) {
        val apps = db.hiddenAppDao().getAll()
        val notes = db.secretNoteDao().getAll()
        val files = db.vaultFileDao().getAll()

        val manifestJson = buildManifestJson(apps, notes, files).toByteArray(Charsets.UTF_8)
        val tempFiles = mutableListOf<File>()

        try {
            val entries = mutableListOf<BackupEntrySource>()
            entries.add(
                BackupEntrySource("manifest.json", manifestJson.size.toLong()) {
                    ByteArrayInputStream(manifestJson)
                }
            )

            // Stream-decrypt each file blob into a short-lived temp file ONLY inside private cache
            // (and wipe it immediately in finally) so large files never OOM during archive export.
            for (fileEntity in files) {
                val tmp = File(cacheDir, "exp_${UUID.randomUUID()}.tmp")
                tempFiles.add(tmp)
                FileOutputStream(tmp).use { out ->
                    fileStore.decryptToStream(fileEntity, fileWrapKey, out)
                }
                entries.add(
                    BackupEntrySource("blobs/${fileEntity.id}", tmp.length()) {
                        FileInputStream(tmp)
                    }
                )
            }

            val outStream = resolver.openOutputStream(destUri)
                ?: throw IllegalStateException("Cannot open destination URI for backup")
            outStream.use { out ->
                if (passphrase != null) {
                    VaultBackupArchive.exportWithPassphrase(passphrase, entries, out, kdf)
                } else if (recipientPublicKey != null) {
                    VaultBackupArchive.exportForPublicKey(recipientPublicKey, entries, out)
                } else {
                    throw IllegalArgumentException("Either passphrase or recipientPublicKey is required")
                }
            }
            apps.size + notes.size + files.size
        } finally {
            tempFiles.forEach { EncryptedFileStore.secureDeleteFile(it) }
        }
    }

    suspend fun peekArchiveMode(resolver: ContentResolver, uri: Uri): Byte = withContext(Dispatchers.IO) {
        val inStream = resolver.openInputStream(uri)
            ?: throw IllegalStateException("Cannot open backup URI")
        inStream.use { VaultBackupArchive.readArchiveMode(it) }
    }

    suspend fun importFromUri(
        resolver: ContentResolver,
        sourceUri: Uri,
        db: VaultDatabase,
        fileStore: EncryptedFileStore,
        fileWrapKey: ByteArray,
        passphrase: ByteArray?,
        recipientPublicKey: HybridPublicKey? = null,
        recipientPrivateKey: HybridPrivateKey? = null
    ): Triple<Int, Int, Int> = withContext(Dispatchers.IO) {
        val stagedBlobs = mutableMapOf<String, File>()
        var manifestBytes: ByteArray? = null

        try {
            val inStream = resolver.openInputStream(sourceUri)
                ?: throw IllegalStateException("Cannot open backup URI")

            val onEntry: (String, InputStream, Long) -> Unit = { name, stream, _ ->
                if (name == "manifest.json") {
                    manifestBytes = stream.readBytes()
                } else if (name.startsWith("blobs/")) {
                    val fileId = name.removePrefix("blobs/")
                    val tmp = File(cacheDir, "imp_${UUID.randomUUID()}.tmp")
                    stagedBlobs[fileId] = tmp
                    FileOutputStream(tmp).use { out ->
                        stream.copyTo(out)
                    }
                }
            }

            inStream.use { input ->
                if (passphrase != null) {
                    VaultBackupArchive.importWithPassphrase(input, passphrase, kdf, onEntry)
                } else {
                    val pub = recipientPublicKey
                        ?: throw IllegalStateException("Recipient PQ public key required for this backup")
                    val priv = recipientPrivateKey
                        ?: throw IllegalStateException("Recipient PQ private key required for this backup")
                    VaultBackupArchive.importWithPrivateKey(input, pub, priv, onEntry)
                }
            }

            val rawManifest = manifestBytes
                ?: throw IllegalStateException("Backup archive missing manifest.json")
            val json = JSONObject(String(rawManifest, Charsets.UTF_8))

            val appsArr = json.optJSONArray("apps") ?: JSONArray()
            var importedApps = 0
            for (i in 0 until appsArr.length()) {
                val obj = appsArr.getJSONObject(i)
                db.hiddenAppDao().upsert(
                    HiddenAppEntity(
                        packageName = obj.getString("packageName"),
                        displayLabel = obj.getString("displayLabel"),
                        category = obj.optString("category", "General"),
                        hideMode = obj.optString("hideMode", "AUTO"),
                        autoRehideOnLock = obj.optBoolean("autoRehideOnLock", true),
                        addedAt = obj.optLong("addedAt", System.currentTimeMillis()),
                        lastLaunchedAt = if (obj.isNull("lastLaunchedAt")) null else obj.getLong("lastLaunchedAt")
                    )
                )
                importedApps++
            }

            val notesArr = json.optJSONArray("notes") ?: JSONArray()
            var importedNotes = 0
            for (i in 0 until notesArr.length()) {
                val obj = notesArr.getJSONObject(i)
                db.secretNoteDao().upsert(
                    SecretNoteEntity(
                        id = obj.getString("id"),
                        title = obj.getString("title"),
                        content = obj.getString("content"),
                        category = obj.optString("category", "Personal"),
                        isPinned = obj.optBoolean("isPinned", false),
                        createdAt = obj.optLong("createdAt", System.currentTimeMillis()),
                        updatedAt = obj.optLong("updatedAt", System.currentTimeMillis())
                    )
                )
                importedNotes++
            }

            val filesArr = json.optJSONArray("files") ?: JSONArray()
            var importedFiles = 0
            for (i in 0 until filesArr.length()) {
                val obj = filesArr.getJSONObject(i)
                val id = obj.getString("id")
                val staged = stagedBlobs[id] ?: continue
                val entity = FileInputStream(staged).use { fIn ->
                    fileStore.importFromStream(
                        originalName = obj.getString("originalName"),
                        mimeType = obj.optString("mimeType", "application/octet-stream"),
                        sizeBytes = staged.length(),
                        inputStream = fIn,
                        fileWrapKey = fileWrapKey,
                        fixedId = id
                    )
                }
                db.vaultFileDao().upsert(entity)
                importedFiles++
            }

            Triple(importedApps, importedNotes, importedFiles)
        } finally {
            stagedBlobs.values.forEach { EncryptedFileStore.secureDeleteFile(it) }
        }
    }

    private fun buildManifestJson(
        apps: List<HiddenAppEntity>,
        notes: List<SecretNoteEntity>,
        files: List<VaultFileEntity>
    ): String {
        val root = JSONObject()
        root.put("version", 1)
        root.put("exportedAt", System.currentTimeMillis())

        val appsArr = JSONArray()
        apps.forEach { app ->
            appsArr.put(
                JSONObject().apply {
                    put("packageName", app.packageName)
                    put("displayLabel", app.displayLabel)
                    put("category", app.category)
                    put("hideMode", app.hideMode)
                    put("autoRehideOnLock", app.autoRehideOnLock)
                    put("addedAt", app.addedAt)
                    put("lastLaunchedAt", app.lastLaunchedAt ?: JSONObject.NULL)
                }
            )
        }
        root.put("apps", appsArr)

        val notesArr = JSONArray()
        notes.forEach { note ->
            notesArr.put(
                JSONObject().apply {
                    put("id", note.id)
                    put("title", note.title)
                    put("content", note.content)
                    put("category", note.category)
                    put("isPinned", note.isPinned)
                    put("createdAt", note.createdAt)
                    put("updatedAt", note.updatedAt)
                }
            )
        }
        root.put("notes", notesArr)

        val filesArr = JSONArray()
        files.forEach { file ->
            filesArr.put(
                JSONObject().apply {
                    put("id", file.id)
                    put("originalName", file.originalName)
                    put("mimeType", file.mimeType)
                    put("sizeBytes", file.sizeBytes)
                    put("createdAt", file.createdAt)
                }
            )
        }
        root.put("files", filesArr)

        return root.toString()
    }
}
