package com.yoursecrets.hider

enum class HideBackendType(val label: String, val scopeDescription: String) {
    LAUNCHER_ONLY(
        label = "Launcher Filter",
        scopeDescription = "Hides apps inside YourSecrets Home Launcher via cryptographic blind index (no root/ADB)."
    ),
    SHIZUKU(
        label = "Shizuku (OS-Level)",
        scopeDescription = "Disables/hides packages system-wide across all launchers without root."
    ),
    ROOT(
        label = "Root (OS-Level)",
        scopeDescription = "Disables/hides packages system-wide via su shell."
    ),
    DEVICE_OWNER(
        label = "Device Owner (OS-Level)",
        scopeDescription = "Hides packages natively via DevicePolicyManager.setApplicationHidden()."
    )
}

data class BackendStatus(
    val type: HideBackendType,
    val available: Boolean,
    val active: Boolean,
    val detail: String
)

interface OsPackageHider {
    val type: HideBackendType
    suspend fun isAvailable(): Boolean
    suspend fun hidePackage(packageName: String): Result<Unit>
    suspend fun unhidePackage(packageName: String): Result<Unit>
}
