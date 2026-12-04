package com.yoursecrets.hider

import android.content.Context
import android.provider.Settings
import android.view.inputmethod.InputMethodManager

/**
 * Validates package names against command/argument injection and blocks hiding critical OS
 * components or YourSecrets itself so users cannot lock themselves out of their device.
 */
object PackageSafetyGuard {
    private val PACKAGE_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z0-9_]+)+$")

    private val PROTECTED_PACKAGES = setOf(
        "android",
        "com.android.systemui",
        "com.android.settings",
        "com.android.phone",
        "com.android.providers.settings",
        "com.android.providers.telephony",
        "com.android.shell",
        "com.android.vending",
        "com.google.android.gms",
        "com.google.android.gsf",
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.android.permissioncontroller",
        "com.google.android.permissioncontroller",
        "com.yoursecrets",
        "com.yoursecrets.debug"
    )

    fun isValidPackageName(packageName: String): Boolean =
        packageName.length <= 255 && PACKAGE_REGEX.matches(packageName)

    fun isProtectedPackage(
        packageName: String,
        selfPackageName: String? = null,
        activeImePackages: Set<String> = emptySet()
    ): Boolean {
        if (!isValidPackageName(packageName)) return true
        if (packageName == selfPackageName) return true
        if (packageName in PROTECTED_PACKAGES) return true
        if (packageName in activeImePackages) return true
        return false
    }

    fun validateOrThrow(
        packageName: String,
        selfPackageName: String? = null,
        activeImePackages: Set<String> = emptySet()
    ): String {
        require(isValidPackageName(packageName)) {
            "Unsafe or invalid Android package name: $packageName"
        }
        require(!isProtectedPackage(packageName, selfPackageName, activeImePackages)) {
            "Package '$packageName' is protected and cannot be hidden"
        }
        return packageName
    }

    fun getActiveImePackages(context: Context): Set<String> {
        val result = mutableSetOf<String>()
        try {
            val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            imm?.enabledInputMethodList?.forEach { result.add(it.packageName) }
            val defaultIme = Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.DEFAULT_INPUT_METHOD
            )
            if (!defaultIme.isNullOrBlank() && defaultIme.contains('/')) {
                result.add(defaultIme.substringBefore('/'))
            }
        } catch (_: Throwable) {
        }
        return result
    }
}
