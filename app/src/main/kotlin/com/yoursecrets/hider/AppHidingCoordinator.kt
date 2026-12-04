package com.yoursecrets.hider

import android.app.role.RoleManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import com.yoursecrets.crypto.VaultProfileRole
import com.yoursecrets.data.db.HiddenAppEntity
import com.yoursecrets.security.DrawerBlindIndex
import com.yoursecrets.security.SecurityPreferences
import com.yoursecrets.security.VaultSessionManager
import com.yoursecrets.security.VaultSessionState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext

/**
 * Coordinates the Hybrid App-Hiding Engine:
 * - Always maintains `LauncherHidingBackend` (`DrawerBlindIndex` + encrypted DB) for defense-in-depth.
 * - Escalates to `DeviceOwnerBackend`, `ShizukuBackend`, or `RootBackend` when available.
 * - Tracks temporarily unhidden apps launched from inside the vault and automatically re-hides
 *   them when the screen turns off or the vault locks.
 */
class AppHidingCoordinator(
    private val context: Context,
    private val securityPreferences: SecurityPreferences,
    private val drawerBlindIndex: DrawerBlindIndex,
    private val sessionManager: VaultSessionManager,
    val deviceOwnerBackend: DeviceOwnerBackend,
    val shizukuBackend: ShizukuBackend,
    val rootBackend: RootBackend
) {
    private val _temporarilyUnhidden = MutableStateFlow<Map<String, HideBackendType>>(emptyMap())
    val temporarilyUnhidden: StateFlow<Map<String, HideBackendType>> = _temporarilyUnhidden.asStateFlow()

    fun isDefaultHomeLauncher(): Boolean {
        val pm = context.packageManager
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.resolveActivity(intent, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
        }
        return resolved?.activityInfo?.packageName == context.packageName
    }

    fun buildDefaultLauncherSettingsIntent(): Intent {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val roleManager = context.getSystemService(RoleManager::class.java)
            if (roleManager != null && roleManager.isRoleAvailable(RoleManager.ROLE_HOME) &&
                !roleManager.isRoleHeld(RoleManager.ROLE_HOME)
            ) {
                return roleManager.createRequestRoleIntent(RoleManager.ROLE_HOME)
            }
        }
        return Intent(Settings.ACTION_HOME_SETTINGS)
    }

    suspend fun getAllBackendStatuses(): List<BackendStatus> {
        val activeType = resolveActiveBackendType()
        val doAvail = deviceOwnerBackend.isAvailable()
        val shizukuAvail = shizukuBackend.isAvailable()
        val rootAvail = rootBackend.isAvailable()

        return listOf(
            BackendStatus(
                type = HideBackendType.DEVICE_OWNER,
                available = doAvail,
                active = activeType == HideBackendType.DEVICE_OWNER,
                detail = if (doAvail) "Provisioned as Device Owner" else "Requires one-time ADB dpm command"
            ),
            BackendStatus(
                type = HideBackendType.SHIZUKU,
                available = shizukuAvail,
                active = activeType == HideBackendType.SHIZUKU,
                detail = when {
                    shizukuAvail -> "Shizuku running and authorized"
                    shizukuBackend.isBinderAlive() -> "Shizuku running; permission required"
                    else -> "Shizuku service not running"
                }
            ),
            BackendStatus(
                type = HideBackendType.ROOT,
                available = rootAvail,
                active = activeType == HideBackendType.ROOT,
                detail = if (rootAvail) "Root shell (su) granted" else "No root access detected"
            ),
            BackendStatus(
                type = HideBackendType.LAUNCHER_ONLY,
                available = true,
                active = activeType == HideBackendType.LAUNCHER_ONLY,
                detail = if (isDefaultHomeLauncher()) {
                    "Active as Default Home Launcher"
                } else {
                    "Set YourSecrets as Default Home to filter drawer"
                }
            )
        )
    }

    suspend fun resolveActiveBackendType(): HideBackendType {
        val preferred = securityPreferences.settings.value.preferredBackend
        if (preferred != null && isBackendAvailable(preferred)) {
            return preferred
        }
        if (deviceOwnerBackend.isAvailable()) return HideBackendType.DEVICE_OWNER
        if (shizukuBackend.isAvailable()) return HideBackendType.SHIZUKU
        if (rootBackend.isAvailable()) return HideBackendType.ROOT
        return HideBackendType.LAUNCHER_ONLY
    }

    private suspend fun isBackendAvailable(type: HideBackendType): Boolean = when (type) {
        HideBackendType.LAUNCHER_ONLY -> true
        HideBackendType.DEVICE_OWNER -> deviceOwnerBackend.isAvailable()
        HideBackendType.SHIZUKU -> shizukuBackend.isAvailable()
        HideBackendType.ROOT -> rootBackend.isAvailable()
    }

    private fun backendFor(type: HideBackendType): OsPackageHider? = when (type) {
        HideBackendType.LAUNCHER_ONLY -> null
        HideBackendType.DEVICE_OWNER -> deviceOwnerBackend
        HideBackendType.SHIZUKU -> shizukuBackend
        HideBackendType.ROOT -> rootBackend
    }

    suspend fun hideApp(
        packageName: String,
        displayLabel: String,
        category: String = "General",
        autoRehideOnLock: Boolean = true
    ): Result<HideBackendType> {
        val session = sessionManager.state.value as? VaultSessionState.Unlocked
            ?: return Result.failure(IllegalStateException("Vault is locked"))

        return try {
            PackageSafetyGuard.validateOrThrow(
                packageName,
                context.packageName,
                PackageSafetyGuard.getActiveImePackages(context)
            )
            val backendType = resolveActiveBackendType()
            val osHider = backendFor(backendType)
            val effectiveBackend = if (osHider != null) {
                val res = osHider.hidePackage(packageName)
                if (res.isSuccess) backendType else HideBackendType.LAUNCHER_ONLY
            } else {
                HideBackendType.LAUNCHER_ONLY
            }

            session.db.hiddenAppDao().upsert(
                HiddenAppEntity(
                    packageName = packageName,
                    displayLabel = displayLabel,
                    category = category,
                    hideMode = effectiveBackend.name,
                    autoRehideOnLock = autoRehideOnLock,
                    addedAt = System.currentTimeMillis()
                )
            )

            if (session.role == VaultProfileRole.REAL) {
                val allPackages = session.db.hiddenAppDao().getAllPackageNames().toSet()
                drawerBlindIndex.updateHiddenPackages(allPackages)
            }
            Result.success(effectiveBackend)
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    suspend fun unhideApp(entity: HiddenAppEntity): Result<Unit> {
        val session = sessionManager.state.value as? VaultSessionState.Unlocked
            ?: return Result.failure(IllegalStateException("Vault is locked"))

        return try {
            val osType = HideBackendType.entries.firstOrNull { it.name == entity.hideMode }
            if (osType != null && osType != HideBackendType.LAUNCHER_ONLY) {
                backendFor(osType)?.unhidePackage(entity.packageName)
            }
            // Also try active backend in case hideMode was stale
            val active = resolveActiveBackendType()
            backendFor(active)?.let { hider ->
                if (hider.isAvailable()) hider.unhidePackage(entity.packageName)
            }

            session.db.hiddenAppDao().deleteByPackage(entity.packageName)
            _temporarilyUnhidden.value = _temporarilyUnhidden.value - entity.packageName

            if (session.role == VaultProfileRole.REAL) {
                val allPackages = session.db.hiddenAppDao().getAllPackageNames().toSet()
                drawerBlindIndex.updateHiddenPackages(allPackages)
            }
            Result.success(Unit)
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    suspend fun launchHiddenApp(entity: HiddenAppEntity): Result<Unit> = withContext(Dispatchers.IO) {
        try {
            val session = sessionManager.state.value as? VaultSessionState.Unlocked
                ?: return@withContext Result.failure(IllegalStateException("Vault is locked"))

            var launchIntent = context.packageManager.getLaunchIntentForPackage(entity.packageName)
            var usedBackend: HideBackendType? = null

            if (launchIntent == null) {
                val storedType = HideBackendType.entries.firstOrNull { it.name == entity.hideMode }
                    ?: resolveActiveBackendType()
                val hider = backendFor(storedType)?.takeIf { it.isAvailable() }
                    ?: backendFor(resolveActiveBackendType())?.takeIf { it.isAvailable() }

                if (hider != null) {
                    val unhideRes = hider.unhidePackage(entity.packageName)
                    if (unhideRes.isSuccess) {
                        usedBackend = hider.type
                        repeat(15) {
                            launchIntent = context.packageManager.getLaunchIntentForPackage(entity.packageName)
                            if (launchIntent != null) return@repeat
                            delay(100L)
                        }
                    }
                }
            }

            val intent = launchIntent ?: return@withContext Result.failure(
                IllegalStateException("App is disabled/hidden at OS level and no privileged backend is active to unhide it.")
            )

            if (usedBackend != null && entity.autoRehideOnLock) {
                _temporarilyUnhidden.value = _temporarilyUnhidden.value + (entity.packageName to usedBackend)
            }

            session.db.hiddenAppDao().updateLastLaunched(entity.packageName, System.currentTimeMillis())
            sessionManager.suppressNextBackgroundLock(durationMs = 4000L)

            withContext(Dispatchers.Main) {
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                context.startActivity(intent)
            }
            Result.success(Unit)
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    suspend fun rehideAllTemporary() {
        val pending = _temporarilyUnhidden.value.toMap()
        if (pending.isEmpty()) return
        for ((pkg, backendType) in pending) {
            val hider = backendFor(backendType)
            if (hider != null && hider.isAvailable()) {
                val res = hider.hidePackage(pkg)
                if (res.isSuccess) {
                    _temporarilyUnhidden.value = _temporarilyUnhidden.value - pkg
                }
            }
        }
    }
}
