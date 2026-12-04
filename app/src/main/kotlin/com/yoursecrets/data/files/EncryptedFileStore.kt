package com.yoursecrets.data.files

import android.content.ContentResolver
import android.net.Uri
import android.provider.OpenableColumns
import com.yoursecrets.crypto.AeadCipher
import com.yoursecrets.crypto.ChunkedAeadStream
import com.yoursecrets.crypto.CryptoProvider
import com.yoursecrets.data.db.VaultFileEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.util.Arrays
import java.util.UUID

/**
 * Manages per-file 256-bit File Encryption Keys (FEK) and 64 KiB chunked AES-256-GCM blobs
 * stored under randomized UUID filenames (leaking zero original filenames or MIME types).
 */
class EncryptedFileStore(private val blobDir: File) {

    init {
        if (!blobDir.exists()) {
            blobDir.mkdirs()
        }
    }

    suspend fun importFromUri(
        contentResolver: ContentResolver,
        uri: Uri,
        fileWrapKey: ByteArray
    ): VaultFileEntity = withContext(Dispatchers.IO) {
        val (displayName, reportedSize) = queryMetadata(contentResolver, uri)
        val mimeType = contentResolver.getType(uri) ?: "application/octet-stream"
        val id = UUID.randomUUID().toString()
        val blobName = UUID.randomUUID().toString().replace("-", "") + ".ysb"
        val blobFile = File(blobDir, blobName)

        val fek = CryptoProvider.randomBytes(32)
        try {
            val input = contentResolver.openInputStream(uri)
                ?: throw IllegalStateException("Unable to open input stream for URI: $uri")
            input.use { inStream ->
                FileOutputStream(blobFile).use { outStream ->
                    ChunkedAeadStream.encryptStream(
                        key = fek,
                        input = inStream,
                        output = outStream,
                        headerAad = id.toByteArray(Charsets.UTF_8)
                    )
                }
            }
            val wrappedFek = AeadCipher.encrypt(
                key = fileWrapKey,
                plaintext = fek,
                aad = id.toByteArray(Charsets.UTF_8)
            )
            val actualSize = if (reportedSize > 0L) reportedSize else blobFile.length()
            VaultFileEntity(
                id = id,
                originalName = displayName,
                mimeType = mimeType,
                sizeBytes = actualSize,
                blobFileName = blobName,
                wrappedFek = wrappedFek,
                createdAt = System.currentTimeMillis()
            )
        } catch (t: Throwable) {
            blobFile.delete()
            throw t
        } finally {
            Arrays.fill(fek, 0.toByte())
        }
    }

    suspend fun importFromStream(
        originalName: String,
        mimeType: String,
        sizeBytes: Long,
        inputStream: InputStream,
        fileWrapKey: ByteArray,
        fixedId: String = UUID.randomUUID().toString()
    ): VaultFileEntity = withContext(Dispatchers.IO) {
        val blobName = UUID.randomUUID().toString().replace("-", "") + ".ysb"
        val blobFile = File(blobDir, blobName)
        val fek = CryptoProvider.randomBytes(32)
        try {
            FileOutputStream(blobFile).use { outStream ->
                ChunkedAeadStream.encryptStream(
                    key = fek,
                    input = inputStream,
                    output = outStream,
                    headerAad = fixedId.toByteArray(Charsets.UTF_8)
                )
            }
            val wrappedFek = AeadCipher.encrypt(
                key = fileWrapKey,
                plaintext = fek,
                aad = fixedId.toByteArray(Charsets.UTF_8)
            )
            VaultFileEntity(
                id = fixedId,
                originalName = originalName,
                mimeType = mimeType,
                sizeBytes = sizeBytes,
                blobFileName = blobName,
                wrappedFek = wrappedFek,
                createdAt = System.currentTimeMillis()
            )
        } catch (t: Throwable) {
            blobFile.delete()
            throw t
        } finally {
            Arrays.fill(fek, 0.toByte())
        }
    }

    suspend fun decryptToBytes(
        entity: VaultFileEntity,
        fileWrapKey: ByteArray,
        maxBytes: Int = 24 * 1024 * 1024
    ): ByteArray = withContext(Dispatchers.IO) {
        require(entity.sizeBytes <= maxBytes) { "File too large for in-memory preview (${entity.sizeBytes} bytes)" }
        val baos = ByteArrayOutputStream()
        decryptToStream(entity, fileWrapKey, baos)
        baos.toByteArray()
    }

    suspend fun decryptToStream(
        entity: VaultFileEntity,
        fileWrapKey: ByteArray,
        outputStream: OutputStream
    ) = withContext(Dispatchers.IO) {
        val blobFile = File(blobDir, entity.blobFileName)
        require(blobFile.exists()) { "Encrypted blob missing for ${entity.originalName}" }
        val fek = AeadCipher.decrypt(
            key = fileWrapKey,
            ivAndCiphertext = entity.wrappedFek,
            aad = entity.id.toByteArray(Charsets.UTF_8)
        )
        try {
            FileInputStream(blobFile).use { inStream ->
                ChunkedAeadStream.decryptStream(
                    key = fek,
                    input = inStream,
                    output = outputStream,
                    headerAad = entity.id.toByteArray(Charsets.UTF_8)
                )
            }
        } finally {
            Arrays.fill(fek, 0.toByte())
        }
    }

    fun blobFile(blobFileName: String): File = File(blobDir, blobFileName)

    fun secureDeleteBlob(blobFileName: String) {
        secureDeleteFile(File(blobDir, blobFileName))
    }

    fun wipeAllBlobs() {
        blobDir.listFiles()?.forEach { secureDeleteFile(it) }
        blobDir.delete()
    }

    private fun queryMetadata(resolver: ContentResolver, uri: Uri): Pair<String, Long> {
        var name = "vault_item_${System.currentTimeMillis()}"
        var size = -1L
        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                        name = cursor.getString(nameIdx)
                    }
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                        size = cursor.getLong(sizeIdx)
                    }
                }
            }
        return name to size
    }

    companion object {
        fun secureDeleteFile(file: File) {
            if (!file.exists()) return
            try {
                if (file.isFile) {
                    val len = minOf(file.length(), 65536L).toInt()
                    if (len > 0) {
                        FileOutputStream(file).use { out ->
                            out.write(CryptoProvider.randomBytes(len))
                            out.fd.sync()
                        }
                    }
                }
            } catch (_: Throwable) {
                // Best-effort overwrite before unlink
            } finally {
                file.delete()
            }
        }
    }
}
