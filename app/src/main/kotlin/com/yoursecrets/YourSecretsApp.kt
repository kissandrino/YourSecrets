package com.yoursecrets

import android.app.Application
import android.content.Context
import android.os.Build
import com.yoursecrets.data.NativeArgon2idKdf
import com.yoursecrets.data.backup.VaultBackupManager
import com.yoursecrets.hider.AppHidingCoordinator
import com.yoursecrets.hider.DeviceOwnerBackend
import com.yoursecrets.hider.RootBackend
import com.yoursecrets.hider.ShizukuBackend
import com.yoursecrets.security.BiometricKeyManager
import com.yoursecrets.security.BruteForceGuard
import com.yoursecrets.security.DrawerBlindIndex
import com.yoursecrets.security.PanicWiper
import com.yoursecrets.security.SecureClipboard
import com.yoursecrets.security.SecurityPreferences
import com.yoursecrets.security.VaultSessionManager
import org.lsposed.hiddenapibypass.HiddenApiBypass
import java.io.File

class AppContainer(context: Context) {
    private val appContext = context.applicationContext

    val kdf = NativeArgon2idKdf(appContext)
    val securityPreferences = SecurityPreferences(appContext)
    val drawerBlindIndex = DrawerBlindIndex(File(appContext.filesDir, "drawer_filter.bin"))
    val biometricKeyManager = BiometricKeyManager(appContext)
    val bruteForceGuard = BruteForceGuard(appContext)
    val secureClipboard = SecureClipboard(appContext)

    val panicWiper = PanicWiper(
        context = appContext,
        biometricKeyManager = biometricKeyManager,
        drawerBlindIndex = drawerBlindIndex,
        bruteForceGuard = bruteForceGuard,
        securityPreferences = securityPreferences
    )

    val sessionManager = VaultSessionManager(
        context = appContext,
        kdf = kdf,
        securityPreferences = securityPreferences,
        biometricKeyManager = biometricKeyManager,
        bruteForceGuard = bruteForceGuard,
        panicWiper = panicWiper,
        drawerBlindIndex = drawerBlindIndex
    )

    val deviceOwnerBackend = DeviceOwnerBackend(appContext)
    val shizukuBackend = ShizukuBackend(appContext)
    val rootBackend = RootBackend(appContext)

    val appHidingCoordinator = AppHidingCoordinator(
        context = appContext,
        securityPreferences = securityPreferences,
        drawerBlindIndex = drawerBlindIndex,
        sessionManager = sessionManager,
        deviceOwnerBackend = deviceOwnerBackend,
        shizukuBackend = shizukuBackend,
        rootBackend = rootBackend
    )

    val backupManager = VaultBackupManager(
        cacheDir = appContext.cacheDir,
        kdf = kdf
    )

    init {
        sessionManager.onVaultLocked = {
            appHidingCoordinator.rehideAllTemporary()
        }
        sessionManager.registerLifecycleObservers()
    }
}

class YourSecretsApp : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                HiddenApiBypass.addHiddenApiExemptions("L")
            } catch (_: Throwable) {
            }
        }
        container = AppContainer(this)
    }
}
