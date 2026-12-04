package com.yoursecrets.security

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager

enum class AppDisguise(
    val aliasClassName: String,
    val displayName: String,
    val description: String
) {
    DEFAULT(
        aliasClassName = "com.yoursecrets.alias.Default",
        displayName = "YourSecrets",
        description = "Standard shield icon and app title"
    ),
    CALCULATOR(
        aliasClassName = "com.yoursecrets.alias.Calculator",
        displayName = "Calculator",
        description = "Opens a real calculator; enter your PIN + '=' to unlock"
    ),
    QUICK_PAD(
        aliasClassName = "com.yoursecrets.alias.QuickPad",
        displayName = "Quick Pad",
        description = "Disguises app icon and title as a simple notepad"
    )
}

/**
 * Switches launcher `<activity-alias>` components without disabling `HomeActivity` (`CATEGORY_HOME`),
 * ensuring disguise toggles never reset the user's Default Home Launcher role.
 */
object DisguiseManager {
    fun applyDisguise(context: Context, target: AppDisguise) {
        val pm = context.applicationContext.packageManager
        val pkg = context.packageName

        // Enable target alias first so there is never zero launcher entry points
        val targetComponent = ComponentName(pkg, target.aliasClassName)
        pm.setComponentEnabledSetting(
            targetComponent,
            PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
            PackageManager.DONT_KILL_APP
        )

        for (alias in AppDisguise.entries) {
            if (alias != target) {
                pm.setComponentEnabledSetting(
                    ComponentName(pkg, alias.aliasClassName),
                    PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                    PackageManager.DONT_KILL_APP
                )
            }
        }
    }
}
