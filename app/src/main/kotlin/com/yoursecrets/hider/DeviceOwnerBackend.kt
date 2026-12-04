package com.yoursecrets.hider

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class YourSecretsDeviceAdminReceiver : DeviceAdminReceiver()

class DeviceOwnerBackend(private val context: Context) : OsPackageHider {
    override val type: HideBackendType = HideBackendType.DEVICE_OWNER

    private val dpm: DevicePolicyManager by lazy {
        context.applicationContext.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
    }

    private val adminComponent: ComponentName by lazy {
        ComponentName(context.applicationContext, YourSecretsDeviceAdminReceiver::class.java)
    }

    override suspend fun isAvailable(): Boolean = withContext(Dispatchers.IO) {
        try {
            dpm.isDeviceOwnerApp(context.packageName)
        } catch (_: Throwable) {
            false
        }
    }

    override suspend fun hidePackage(packageName: String): Result<Unit> =
        setHidden(packageName, hidden = true)

    override suspend fun unhidePackage(packageName: String): Result<Unit> =
        setHidden(packageName, hidden = false)

    private suspend fun setHidden(packageName: String, hidden: Boolean): Result<Unit> =
        withContext(Dispatchers.IO) {
            try {
                PackageSafetyGuard.validateOrThrow(
                    packageName,
                    context.packageName,
                    PackageSafetyGuard.getActiveImePackages(context)
                )
                if (!dpm.isDeviceOwnerApp(context.packageName)) {
                    return@withContext Result.failure(IllegalStateException("App is not Device Owner"))
                }
                val ok = dpm.setApplicationHidden(adminComponent, packageName, hidden)
                if (ok) Result.success(Unit) else Result.failure(
                    IllegalStateException("DevicePolicyManager rejected setApplicationHidden($packageName, $hidden)")
                )
            } catch (t: Throwable) {
                Result.failure(t)
            }
        }
}
