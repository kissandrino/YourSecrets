package com.yoursecrets.data.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface HiddenAppDao {
    @Query("SELECT * FROM hidden_apps ORDER BY displayLabel COLLATE NOCASE ASC")
    fun observeAll(): Flow<List<HiddenAppEntity>>

    @Query("SELECT * FROM hidden_apps")
    suspend fun getAll(): List<HiddenAppEntity>

    @Query("SELECT packageName FROM hidden_apps")
    suspend fun getAllPackageNames(): List<String>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(app: HiddenAppEntity)

    @Query("UPDATE hidden_apps SET lastLaunchedAt = :timestamp WHERE packageName = :packageName")
    suspend fun updateLastLaunched(packageName: String, timestamp: Long)

    @Query("DELETE FROM hidden_apps WHERE packageName = :packageName")
    suspend fun deleteByPackage(packageName: String)
}

@Dao
interface SecretNoteDao {
    @Query("SELECT * FROM secret_notes ORDER BY isPinned DESC, updatedAt DESC")
    fun observeAll(): Flow<List<SecretNoteEntity>>

    @Query("SELECT * FROM secret_notes")
    suspend fun getAll(): List<SecretNoteEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(note: SecretNoteEntity)

    @Query("DELETE FROM secret_notes WHERE id = :id")
    suspend fun deleteById(id: String)
}

@Dao
interface VaultFileDao {
    @Query("SELECT * FROM vault_files ORDER BY createdAt DESC")
    fun observeAll(): Flow<List<VaultFileEntity>>

    @Query("SELECT * FROM vault_files")
    suspend fun getAll(): List<VaultFileEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(file: VaultFileEntity)

    @Query("DELETE FROM vault_files WHERE id = :id")
    suspend fun deleteById(id: String)
}
