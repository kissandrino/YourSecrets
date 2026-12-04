package com.yoursecrets.security

import android.content.Context
import android.content.SharedPreferences
import com.yoursecrets.hider.HideBackendType
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class SecuritySettingsSnapshot(
    val autoLockSeconds: Int = 0, // 0 = immediate when backgrounded
    val biometricEnabled: Boolean = false,
    val panicWipeThreshold: Int = 0, // 0 = off, else 5/10/15 failed attempts
    val disguise: AppDisguise = AppDisguise.DEFAULT,
    val preferredBackend: HideBackendType? = null, // null = auto highest privilege
    val flagSecureEnabled: Boolean = true,
    val showVaultPillOnHome: Boolean = true
)

/**
 * Stores strictly non-sensitive UI/security preferences.
 * Never persists PINs, passwords, keys, or hidden package names.
 */
class SecurityPreferences(context: Context) {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences("ys_prefs", Context.MODE_PRIVATE)

    private val _settings = MutableStateFlow(load())
    val settings: StateFlow<SecuritySettingsSnapshot> = _settings.asStateFlow()

    private fun load(): SecuritySettingsSnapshot {
        val disguiseName = prefs.getString(KEY_DISGUISE, AppDisguise.DEFAULT.name)
        val disguise = AppDisguise.entries.firstOrNull { it.name == disguiseName } ?: AppDisguise.DEFAULT
        val backendName = prefs.getString(KEY_BACKEND, null)
        val backend = HideBackendType.entries.firstOrNull { it.name == backendName }
        return SecuritySettingsSnapshot(
            autoLockSeconds = prefs.getInt(KEY_AUTOLOCK_SEC, 0),
            biometricEnabled = prefs.getBoolean(KEY_BIO_ENABLED, false),
            panicWipeThreshold = prefs.getInt(KEY_PANIC_THRESHOLD, 0),
            disguise = disguise,
            preferredBackend = backend,
            flagSecureEnabled = prefs.getBoolean(KEY_FLAG_SECURE, true),
            showVaultPillOnHome = prefs.getBoolean(KEY_HOME_VAULT_PILL, true)
        )
    }

    fun setAutoLockSeconds(seconds: Int) {
        prefs.edit().putInt(KEY_AUTOLOCK_SEC, seconds).apply()
        _settings.value = load()
    }

    fun setBiometricEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_BIO_ENABLED, enabled).apply()
        _settings.value = load()
    }

    fun setPanicWipeThreshold(threshold: Int) {
        prefs.edit().putInt(KEY_PANIC_THRESHOLD, threshold).apply()
        _settings.value = load()
    }

    fun setDisguise(disguise: AppDisguise) {
        prefs.edit().putString(KEY_DISGUISE, disguise.name).apply()
        _settings.value = load()
    }

    fun setPreferredBackend(backend: HideBackendType?) {
        prefs.edit().putString(KEY_BACKEND, backend?.name).apply()
        _settings.value = load()
    }

    fun setFlagSecureEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_FLAG_SECURE, enabled).apply()
        _settings.value = load()
    }

    fun setShowVaultPillOnHome(show: Boolean) {
        prefs.edit().putBoolean(KEY_HOME_VAULT_PILL, show).apply()
        _settings.value = load()
    }

    fun resetSecurityDefaults() {
        prefs.edit()
            .putBoolean(KEY_BIO_ENABLED, false)
            .putInt(KEY_PANIC_THRESHOLD, 0)
            .apply()
        _settings.value = load()
    }

    private companion object {
        const val KEY_AUTOLOCK_SEC = "auto_lock_sec"
        const val KEY_BIO_ENABLED = "bio_enabled"
        const val KEY_PANIC_THRESHOLD = "panic_threshold"
        const val KEY_DISGUISE = "disguise"
        const val KEY_BACKEND = "preferred_backend"
        const val KEY_FLAG_SECURE = "flag_secure"
        const val KEY_HOME_VAULT_PILL = "home_vault_pill"
    }
}
