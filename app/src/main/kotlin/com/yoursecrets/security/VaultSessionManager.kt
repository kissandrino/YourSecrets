package com.yoursecrets.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import com.yoursecrets.crypto.Argon2Params
import com.yoursecrets.crypto.DerivedVaultKeys
import com.yoursecrets.crypto.DuressAction
import com.yoursecrets.crypto.HybridPrivateKey
import com.yoursecrets.crypto.HybridPublicKey
import com.yoursecrets.crypto.PasswordKdf
import com.yoursecrets.crypto.VaultKeyring
import com.yoursecrets.crypto.VaultProfileRole
import com.yoursecrets.data.db.VaultDatabase
import com.yoursecrets.data.files.EncryptedFileStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Arrays

sealed interface VaultSessionState {
    data object Uninitialized : VaultSessionState
    data object Locked : VaultSessionState
    data class Unlocked(
        val role: VaultProfileRole,
        val db: VaultDatabase,
        val fileStore: EncryptedFileStore,
        val keys: DerivedVaultKeys,
        val pqPublicKey: HybridPublicKey?,
        val pqPrivateKey: HybridPrivateKey?,
        val unlockedViaBiometric: Boolean
    ) : VaultSessionState
}

sealed interface UnlockOutcome {
    data class Success(val role: VaultProfileRole) : UnlockOutcome
    data object WipedOnly : UnlockOutcome
    data class LockedOut(val remainingMillis: Long) : UnlockOutcome
    data class Failed(val attempts: Int, val cooldownMillis: Long, val panicWiped: Boolean) : UnlockOutcome
}

class VaultSessionManager(
    private val context: Context,
    private val kdf: PasswordKdf,
    private val securityPreferences: SecurityPreferences,
    private val biometricKeyManager: BiometricKeyManager,
    private val bruteForceGuard: BruteForceGuard,
    private val panicWiper: PanicWiper,
    private val drawerBlindIndex: DrawerBlindIndex
) {
    private val headerFile = File(context.filesDir, "vault_header.bin")
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private val _state = MutableStateFlow<VaultSessionState>(
        if (headerFile.exists()) VaultSessionState.Locked else VaultSessionState.Uninitialized
    )
    val state: StateFlow<VaultSessionState> = _state.asStateFlow()

    private var backgroundLockJob: Job? = null
    @Volatile
    private var suppressNextBackgroundLockUntilMs: Long = 0L

    var onVaultLocked: (suspend () -> Unit)? = null

    private val screenOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context?, intent: Intent?) {
            if (intent?.action == Intent.ACTION_SCREEN_OFF) {
                lock(immediate = true)
            }
        }
    }

    fun registerLifecycleObservers() {
        ProcessLifecycleOwner.get().lifecycle.addObserver(object : DefaultLifecycleObserver {
            override fun onStop(owner: LifecycleOwner) {
                if (_state.value !is VaultSessionState.Unlocked) return
                val now = System.currentTimeMillis()
                if (now < suppressNextBackgroundLockUntilMs) return

                val delaySec = securityPreferences.settings.value.autoLockSeconds
                if (delaySec <= 0) {
                    lock(immediate = true)
                } else {
                    backgroundLockJob?.cancel()
                    backgroundLockJob = scope.launch {
                        delay(delaySec * 1000L)
                        lock(immediate = true)
                    }
                }
            }

            override fun onStart(owner: LifecycleOwner) {
                backgroundLockJob?.cancel()
                backgroundLockJob = null
            }
        })

        context.applicationContext.registerReceiver(
            screenOffReceiver,
            IntentFilter(Intent.ACTION_SCREEN_OFF)
        )
    }

    fun suppressNextBackgroundLock(durationMs: Long = 5000L) {
        suppressNextBackgroundLockUntilMs = System.currentTimeMillis() + durationMs
    }

    fun refreshInitializationState() {
        if (_state.value !is VaultSessionState.Unlocked) {
            _state.value = if (headerFile.exists()) VaultSessionState.Locked else VaultSessionState.Uninitialized
        }
    }

    suspend fun initializeVault(secret: ByteArray): VaultSessionState.Unlocked = withContext(Dispatchers.Default) {
        try {
            val (header, keyringSession) = VaultKeyring.createInitialKeyring(
                realSecret = secret,
                kdf = kdf,
                params = PRODUCTION_ARGON2_PARAMS
            )
            headerFile.writeBytes(header)
            bruteForceGuard.reset()
            biometricKeyManager.markSecretVerifiedSinceBoot()

            val unlocked = openProfileSession(
                role = VaultProfileRole.REAL,
                keys = keyringSession.keys,
                pqPublicKey = keyringSession.pqPublicKey,
                pqPrivateKey = keyringSession.pqPrivateKey,
                viaBiometric = false
            )
            _state.value = unlocked
            unlocked
        } finally {
            Arrays.fill(secret, 0.toByte())
        }
    }

    suspend fun unlockWithSecret(secret: ByteArray): UnlockOutcome = withContext(Dispatchers.Default) {
        try {
            val remaining = bruteForceGuard.getRemainingCooldownMillis()
            if (remaining > 0L) {
                return@withContext UnlockOutcome.LockedOut(remaining)
            }
            if (!headerFile.exists()) {
                _state.value = VaultSessionState.Uninitialized
                return@withContext UnlockOutcome.Failed(0, 0L, panicWiped = false)
            }

            val headerBytes = headerFile.readBytes()
            val keyringSession = VaultKeyring.unlock(headerBytes, secret, kdf)
            if (keyringSession == null) {
                val threshold = securityPreferences.settings.value.panicWipeThreshold
                val result = bruteForceGuard.recordFailure(threshold)
                if (result.shouldPanicWipe) {
                    panicWiper.wipeRealVault(keepDecoy = false)
                    _state.value = VaultSessionState.Uninitialized
                    return@withContext UnlockOutcome.Failed(
                        result.failedAttempts,
                        result.cooldownMillis,
                        panicWiped = true
                    )
                }
                return@withContext UnlockOutcome.Failed(
                    result.failedAttempts,
                    result.cooldownMillis,
                    panicWiped = false
                )
            }

            bruteForceGuard.reset()

            if (keyringSession.role == VaultProfileRole.DECOY) {
                when (keyringSession.duressAction) {
                    DuressAction.WIPE_REAL_ONLY -> {
                        keyringSession.close()
                        panicWiper.wipeRealVault(keepDecoy = false)
                        _state.value = VaultSessionState.Uninitialized
                        return@withContext UnlockOutcome.WipedOnly
                    }
                    DuressAction.WIPE_REAL_AND_OPEN_DECOY -> {
                        panicWiper.wipeRealVault(keepDecoy = true)
                    }
                    DuressAction.OPEN_DECOY, DuressAction.NONE -> Unit
                }
            } else {
                biometricKeyManager.markSecretVerifiedSinceBoot()
            }

            val unlocked = openProfileSession(
                role = keyringSession.role,
                keys = keyringSession.keys,
                pqPublicKey = keyringSession.pqPublicKey,
                pqPrivateKey = keyringSession.pqPrivateKey,
                viaBiometric = false
            )
            if (unlocked.role == VaultProfileRole.REAL) {
                syncBlindIndexFromDb(unlocked.db)
            }
            _state.value = unlocked
            UnlockOutcome.Success(unlocked.role)
        } finally {
            Arrays.fill(secret, 0.toByte())
        }
    }

    suspend fun unlockWithBiometricVmk(vmk: ByteArray): UnlockOutcome = withContext(Dispatchers.Default) {
        try {
            val remaining = bruteForceGuard.getRemainingCooldownMillis()
            if (remaining > 0L) {
                return@withContext UnlockOutcome.LockedOut(remaining)
            }
            val derived = VaultKeyring.deriveSubKeys(vmk)
            val unlocked = openProfileSession(
                role = VaultProfileRole.REAL,
                keys = derived,
                pqPublicKey = null,
                pqPrivateKey = null,
                viaBiometric = true
            )
            // Verify SQLCipher accepts the derived key cleanly before exposing Unlocked state
            unlocked.db.hiddenAppDao().getAllPackageNames()
            syncBlindIndexFromDb(unlocked.db)
            bruteForceGuard.reset()
            _state.value = unlocked
            UnlockOutcome.Success(VaultProfileRole.REAL)
        } catch (_: Throwable) {
            biometricKeyManager.invalidate()
            securityPreferences.setBiometricEnabled(false)
            UnlockOutcome.Failed(0, 0L, panicWiped = false)
        } finally {
            Arrays.fill(vmk, 0.toByte())
        }
    }

    suspend fun changePrimarySecret(currentSecret: ByteArray, newSecret: ByteArray): Result<Unit> =
        withContext(Dispatchers.Default) {
            try {
                val updated = VaultKeyring.changePrimarySecret(
                    headerBytes = headerFile.readBytes(),
                    currentSecret = currentSecret,
                    newSecret = newSecret,
                    kdf = kdf,
                    params = PRODUCTION_ARGON2_PARAMS
                )
                headerFile.writeBytes(updated)
                Result.success(Unit)
            } catch (t: Throwable) {
                Result.failure(t)
            } finally {
                Arrays.fill(currentSecret, 0.toByte())
                Arrays.fill(newSecret, 0.toByte())
            }
        }

    suspend fun configureDecoyVault(decoySecret: ByteArray, action: DuressAction): Result<Unit> =
        withContext(Dispatchers.Default) {
            try {
                val updated = VaultKeyring.addOrReplaceDecoySlot(
                    headerBytes = headerFile.readBytes(),
                    decoySecret = decoySecret,
                    duressAction = action,
                    kdf = kdf,
                    params = PRODUCTION_ARGON2_PARAMS
                )
                headerFile.writeBytes(updated)
                Result.success(Unit)
            } catch (t: Throwable) {
                Result.failure(t)
            } finally {
                Arrays.fill(decoySecret, 0.toByte())
            }
        }

    suspend fun removeDecoyVault() = withContext(Dispatchers.IO) {
        if (headerFile.exists()) {
            val updated = VaultKeyring.removeDecoySlot(headerFile.readBytes())
            headerFile.writeBytes(updated)
        }
    }

    suspend fun executeManualPanicWipe() = withContext(Dispatchers.IO) {
        lock(immediate = true)
        panicWiper.wipeRealVault(keepDecoy = false)
        _state.value = VaultSessionState.Uninitialized
    }

    fun lock(immediate: Boolean = true) {
        if (immediate) {
            backgroundLockJob?.cancel()
            backgroundLockJob = null
        }
        val current = _state.value
        if (current is VaultSessionState.Unlocked) {
            try {
                current.db.close()
            } catch (_: Throwable) {
            }
            current.keys.close()
            current.pqPrivateKey?.close()
            _state.value = if (headerFile.exists()) VaultSessionState.Locked else VaultSessionState.Uninitialized

            scope.launch(Dispatchers.IO) {
                context.cacheDir.listFiles()?.forEach { file ->
                    if (file.name.startsWith("preview_") || file.name.endsWith(".tmp")) {
                        EncryptedFileStore.secureDeleteFile(file)
                    }
                }
                onVaultLocked?.invoke()
            }
        }
    }

    private fun openProfileSession(
        role: VaultProfileRole,
        keys: DerivedVaultKeys,
        pqPublicKey: HybridPublicKey?,
        pqPrivateKey: HybridPrivateKey?,
        viaBiometric: Boolean
    ): VaultSessionState.Unlocked {
        val dbName = if (role == VaultProfileRole.REAL) "vault_r.db" else "vault_d.db"
        val blobDirName = if (role == VaultProfileRole.REAL) "blobs_r" else "blobs_d"
        val db = VaultDatabase.open(context, dbName, keys.sqlCipherHexKey.borrow())
        val fileStore = EncryptedFileStore(File(context.filesDir, blobDirName))
        return VaultSessionState.Unlocked(
            role = role,
            db = db,
            fileStore = fileStore,
            keys = keys,
            pqPublicKey = pqPublicKey,
            pqPrivateKey = pqPrivateKey,
            unlockedViaBiometric = viaBiometric
        )
    }

    private suspend fun syncBlindIndexFromDb(db: VaultDatabase) {
        val packages = db.hiddenAppDao().getAllPackageNames().toSet()
        drawerBlindIndex.updateHiddenPackages(packages)
    }

    companion object {
        // 64 MiB memory-hard Argon2id with 3 passes, 2 lanes (fast on modern ARM64, strong vs GPU/ASIC)
        val PRODUCTION_ARGON2_PARAMS = Argon2Params(
            memoryKiB = 65536,
            iterations = 3,
            parallelism = 2,
            outputLen = 32
        )
    }
}
