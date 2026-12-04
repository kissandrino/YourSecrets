package com.yoursecrets.ui.launcher

import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.setValue
import com.yoursecrets.YourSecretsApp
import com.yoursecrets.ui.theme.YourSecretsTheme
import com.yoursecrets.ui.vault.VaultActivity

/**
 * Minimalist privacy-first Home Launcher (`CATEGORY_HOME`).
 * Filters hidden apps in real time via `DrawerBlindIndex` without holding any plaintext hidden
 * package list or decryption keys in memory when locked.
 */
class HomeActivity : ComponentActivity() {
    private var reloadTick by mutableIntStateOf(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT)
        )

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                // Home screen consumes back press
            }
        })

        val appContainer = (application as YourSecretsApp).container
        val iconCache = AppIconCache(this)

        setContent {
            YourSecretsTheme {
                val settings by appContainer.securityPreferences.settings.collectAsState()
                HomeScreen(
                    reloadTick = reloadTick,
                    iconCache = iconCache,
                    blindIndex = appContainer.drawerBlindIndex,
                    showVaultPill = settings.showVaultPillOnHome,
                    onLaunchApp = { pkg ->
                        packageManager.getLaunchIntentForPackage(pkg)?.let { intent ->
                            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            startActivity(intent)
                        }
                    },
                    onOpenVault = {
                        startActivity(Intent(this, VaultActivity::class.java))
                    }
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        val container = (application as YourSecretsApp).container
        container.drawerBlindIndex.reloadFromDisk()
        reloadTick++
    }
}
