package com.yoursecrets.ui.vault

import android.graphics.Color
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.fragment.app.FragmentActivity
import com.yoursecrets.YourSecretsApp
import com.yoursecrets.security.VaultSessionState
import com.yoursecrets.ui.onboarding.OnboardingScreen
import com.yoursecrets.ui.theme.YourSecretsTheme
import com.yoursecrets.ui.unlock.UnlockScreen

/**
 * Primary Vault host activity.
 * Extends [FragmentActivity] for [androidx.biometric.BiometricPrompt] compatibility and
 * enforces [WindowManager.LayoutParams.FLAG_SECURE] so screenshots and recent-apps thumbnails
 * are blocked by the OS.
 */
class VaultActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val container = (application as YourSecretsApp).container
        if (container.securityPreferences.settings.value.flagSecureEnabled) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT)
        )

        setContent {
            YourSecretsTheme {
                val sessionState by container.sessionManager.state.collectAsState()
                when (val s = sessionState) {
                    is VaultSessionState.Uninitialized -> {
                        OnboardingScreen(
                            container = container,
                            onCompleted = { /* StateFlow automatically transitions to Unlocked */ }
                        )
                    }
                    is VaultSessionState.Locked -> {
                        UnlockScreen(container = container)
                    }
                    is VaultSessionState.Unlocked -> {
                        VaultHomeScreen(container = container, session = s)
                    }
                }
            }
        }
    }
}
