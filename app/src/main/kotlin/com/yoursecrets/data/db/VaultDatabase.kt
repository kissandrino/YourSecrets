package com.yoursecrets.data.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory
import java.util.Arrays

@Database(
    entities = [
        HiddenAppEntity::class,
        SecretNoteEntity::class,
        VaultFileEntity::class
    ],
    version = 1,
    exportSchema = false
)
abstract class VaultDatabase : RoomDatabase() {
    abstract fun hiddenAppDao(): HiddenAppDao
    abstract fun secretNoteDao(): SecretNoteDao
    abstract fun vaultFileDao(): VaultFileDao

    companion object {
        @Volatile
        private var nativeLoaded = false

        fun ensureNativeLoaded() {
            if (!nativeLoaded) {
                synchronized(this) {
                    if (!nativeLoaded) {
                        System.loadLibrary("sqlcipher")
                        nativeLoaded = true
                    }
                }
            }
        }

        fun open(context: Context, dbFileName: String, sqlCipherHexKey: ByteArray): VaultDatabase {
            ensureNativeLoaded()
            val keyCopy = sqlCipherHexKey.copyOf()
            val factory = SupportOpenHelperFactory(keyCopy)
            return try {
                Room.databaseBuilder(
                    context.applicationContext,
                    VaultDatabase::class.java,
                    dbFileName
                )
                    .openHelperFactory(factory)
                    .setJournalMode(JournalMode.WRITE_AHEAD_LOGGING)
                    .build()
            } finally {
                // SupportOpenHelperFactory copies or clears its passphrase internally; zero our temporary copy if still untouched.
                Arrays.fill(keyCopy, 0.toByte())
            }
        }
    }
}
