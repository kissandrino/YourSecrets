package com.yoursecrets.data.db

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "hidden_apps")
data class HiddenAppEntity(
    @PrimaryKey
    val packageName: String,
    val displayLabel: String,
    val category: String = "General",
    val hideMode: String = "AUTO",
    val autoRehideOnLock: Boolean = true,
    val addedAt: Long = System.currentTimeMillis(),
    val lastLaunchedAt: Long? = null
)

@Entity(tableName = "secret_notes")
data class SecretNoteEntity(
    @PrimaryKey
    val id: String,
    val title: String,
    val content: String,
    val category: String = "Personal",
    val isPinned: Boolean = false,
    val createdAt: Long = System.currentTimeMillis(),
    val updatedAt: Long = System.currentTimeMillis()
)

@Entity(tableName = "vault_files")
data class VaultFileEntity(
    @PrimaryKey
    val id: String,
    val originalName: String,
    val mimeType: String,
    val sizeBytes: Long,
    val blobFileName: String,
    val wrappedFek: ByteArray,
    val createdAt: Long = System.currentTimeMillis()
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is VaultFileEntity) return false
        return id == other.id &&
            originalName == other.originalName &&
            mimeType == other.mimeType &&
            sizeBytes == other.sizeBytes &&
            blobFileName == other.blobFileName &&
            wrappedFek.contentEquals(other.wrappedFek) &&
            createdAt == other.createdAt
    }

    override fun hashCode(): Int {
        var result = id.hashCode()
        result = 31 * result + originalName.hashCode()
        result = 31 * result + mimeType.hashCode()
        result = 31 * result + sizeBytes.hashCode()
        result = 31 * result + blobFileName.hashCode()
        result = 31 * result + wrappedFek.contentHashCode()
        result = 31 * result + createdAt.hashCode()
        return result
    }
}
