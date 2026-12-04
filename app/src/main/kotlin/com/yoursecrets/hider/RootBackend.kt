package com.yoursecrets.hider

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class RootBackend(private val context: Context) : OsPackageHider {
    override val type: HideBackendType = HideBackendType.ROOT

    @Volatile
    private var cachedRootCheck: Boolean? = null

    override suspend fun isAvailable(): Boolean = withContext(Dispatchers.IO) {
        cachedRootCheck?.let { return@withContext it }
        probeRoot()
    }

    suspend fun probeRoot(): Boolean = withContext(Dispatchers.IO) {
        val available = try {
            val proc = ProcessBuilder("su", "-c", "id")
                .redirectErrorStream(true)
                .start()
            val out = proc.inputStream.bufferedReader().readText()
            proc.waitFor() == 0 && out.contains("uid=0")
        } catch (_: Throwable) {
            false
        }
        cachedRootCheck = available
        available
    }

    override suspend fun hidePackage(packageName: String): Result<Unit> =
        runSuCommand(packageName, hidden = true)

    override suspend fun unhidePackage(packageName: String): Result<Unit> =
        runSuCommand(packageName, hidden = false)

    private suspend fun runSuCommand(packageName: String, hidden: Boolean): Result<Unit> =
        withContext(Dispatchers.IO) {
            try {
                val safePkg = PackageSafetyGuard.validateOrThrow(
                    packageName,
                    context.packageName,
                    PackageSafetyGuard.getActiveImePackages(context)
                )
                val cmd = if (hidden) {
                    "cmd package disable-user --user 0 $safePkg"
                } else {
                    "cmd package enable $safePkg"
                }
                val proc = ProcessBuilder("su", "-c", cmd)
                    .redirectErrorStream(true)
                    .start()
                val exit = proc.waitFor()
                if (exit == 0) {
                    Result.success(Unit)
                } else {
                    val err = proc.inputStream.bufferedReader().readText().trim()
                    Result.failure(IllegalStateException("su exited with $exit: $err"))
                }
            } catch (t: Throwable) {
                Result.failure(t)
            }
        }
}
