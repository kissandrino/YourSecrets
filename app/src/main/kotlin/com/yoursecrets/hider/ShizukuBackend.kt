package com.yoursecrets.hider

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.IBinder
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import rikka.shizuku.Shizuku
import kotlin.system.exitProcess

/**
 * Privileged Shizuku UserService running in the ADB/shell UID so OS-level package disable/enable
 * works across Android 10–16 without root.
 */
class ShizukuPackageService : IPackageHiderService.Stub() {
    override fun setPackageHidden(packageName: String, hidden: Boolean): Int {
        if (!PackageSafetyGuard.isValidPackageName(packageName) ||
            PackageSafetyGuard.isProtectedPackage(packageName)
        ) {
            return -1
        }
        val args = if (hidden) {
            listOf("cmd", "package", "disable-user", "--user", "0", packageName)
        } else {
            listOf("cmd", "package", "enable", packageName)
        }
        return try {
            val process = ProcessBuilder(args)
                .redirectErrorStream(true)
                .start()
            val exitCode = process.waitFor()
            exitCode
        } catch (_: Throwable) {
            -2
        }
    }

    override fun destroy() {
        exitProcess(0)
    }
}

class ShizukuBackend(private val context: Context) : OsPackageHider {
    override val type: HideBackendType = HideBackendType.SHIZUKU

    override suspend fun isAvailable(): Boolean = withContext(Dispatchers.IO) {
        try {
            Shizuku.pingBinder() &&
                Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
        } catch (_: Throwable) {
            false
        }
    }

    fun isBinderAlive(): Boolean = try {
        Shizuku.pingBinder()
    } catch (_: Throwable) {
        false
    }

    fun hasPermission(): Boolean = try {
        Shizuku.pingBinder() && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
    } catch (_: Throwable) {
        false
    }

    override suspend fun hidePackage(packageName: String): Result<Unit> =
        executeHidden(packageName, hidden = true)

    override suspend fun unhidePackage(packageName: String): Result<Unit> =
        executeHidden(packageName, hidden = false)

    private suspend fun executeHidden(packageName: String, hidden: Boolean): Result<Unit> =
        withContext(Dispatchers.IO) {
            try {
                PackageSafetyGuard.validateOrThrow(
                    packageName,
                    context.packageName,
                    PackageSafetyGuard.getActiveImePackages(context)
                )
                if (!isAvailable()) {
                    return@withContext Result.failure(IllegalStateException("Shizuku service not ready or unauthorized"))
                }

                val serviceDeferred = CompletableDeferred<IPackageHiderService>()
                val args = Shizuku.UserServiceArgs(
                    ComponentName(context.packageName, ShizukuPackageService::class.java.name)
                )
                    .daemon(false)
                    .processNameSuffix("shizuku_hider")
                    .debuggable(false)
                    .version(1)

                val connection = object : ServiceConnection {
                    override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                        val iface = IPackageHiderService.Stub.asInterface(service)
                        if (iface != null) {
                            serviceDeferred.complete(iface)
                        } else {
                            serviceDeferred.completeExceptionally(IllegalStateException("Null Shizuku binder"))
                        }
                    }

                    override fun onServiceDisconnected(name: ComponentName?) {
                        if (!serviceDeferred.isCompleted) {
                            serviceDeferred.completeExceptionally(IllegalStateException("Shizuku disconnected"))
                        }
                    }
                }

                Shizuku.bindUserService(args, connection)
                try {
                    val svc = withTimeout(5_000L) { serviceDeferred.await() }
                    val code = svc.setPackageHidden(packageName, hidden)
                    if (code == 0) {
                        Result.success(Unit)
                    } else {
                        Result.failure(IllegalStateException("Shizuku package cmd exited with $code"))
                    }
                } finally {
                    try {
                        Shizuku.unbindUserService(args, connection, true)
                    } catch (_: Throwable) {
                    }
                }
            } catch (t: Throwable) {
                Result.failure(t)
            }
        }
}
