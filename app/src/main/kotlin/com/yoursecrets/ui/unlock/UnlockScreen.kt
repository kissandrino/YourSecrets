package com.yoursecrets.ui.unlock

import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Backspace
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.yoursecrets.AppContainer
import com.yoursecrets.security.UnlockOutcome
import com.yoursecrets.ui.theme.YourSecretsColors
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable
fun UnlockScreen(
    container: AppContainer
) {
    val settings by container.securityPreferences.settings.collectAsState()
    var passphraseMode by remember { mutableStateOf(false) }
    var input by remember { mutableStateOf("") }
    var isUnlocking by remember { mutableStateOf(false) }
    var statusMessage by remember { mutableStateOf<String?>(null) }
    var cooldownMs by remember { mutableLongStateOf(container.bruteForceGuard.getRemainingCooldownMillis()) }
    var failedCount by remember { mutableIntStateOf(container.bruteForceGuard.getFailedAttempts()) }

    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    LaunchedEffect(cooldownMs) {
        if (cooldownMs > 0L) {
            delay(1000L)
            cooldownMs = container.bruteForceGuard.getRemainingCooldownMillis()
        }
    }

    val canUseBio = settings.biometricEnabled &&
        container.biometricKeyManager.canUseBiometricUnlockNow() &&
        cooldownMs <= 0L

    fun submitSecret(secretText: String) {
        if (secretText.isEmpty() || isUnlocking || cooldownMs > 0L) return
        isUnlocking = true
        statusMessage = null
        scope.launch {
            val outcome = container.sessionManager.unlockWithSecret(secretText.toByteArray(Charsets.UTF_8))
            input = ""
            isUnlocking = false
            when (outcome) {
                is UnlockOutcome.Success -> Unit
                is UnlockOutcome.WipedOnly -> {
                    statusMessage = "Vault reset."
                }
                is UnlockOutcome.LockedOut -> {
                    cooldownMs = outcome.remainingMillis
                }
                is UnlockOutcome.Failed -> {
                    failedCount = outcome.attempts
                    cooldownMs = outcome.cooldownMillis
                    statusMessage = if (outcome.panicWiped) {
                        "Maximum attempts exceeded. Vault wiped."
                    } else {
                        "Invalid credentials ($failedCount failed)"
                    }
                }
            }
        }
    }

    fun triggerBiometricPrompt() {
        val activity = context as? FragmentActivity ?: return
        try {
            val cipher = container.biometricKeyManager.createUnlockCipher()
            val prompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        val authedCipher = result.cryptoObject?.cipher ?: return
                        scope.launch {
                            isUnlocking = true
                            try {
                                val vmk = container.biometricKeyManager.unsealVmk(authedCipher)
                                val outcome = container.sessionManager.unlockWithBiometricVmk(vmk)
                                if (outcome is UnlockOutcome.Failed) {
                                    statusMessage = "Biometric key invalidated. Enter PIN/Passphrase."
                                }
                            } catch (_: Throwable) {
                                statusMessage = "Biometric decryption failed. Use PIN/Passphrase."
                            } finally {
                                isUnlocking = false
                            }
                        }
                    }
                }
            )
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Unlock YourSecrets")
                .setSubtitle("Authenticate with Strong Biometrics")
                .setNegativeButtonText("Use PIN / Passphrase")
                .build()
            prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
        } catch (_: Throwable) {
            statusMessage = "Biometric key requires PIN/Passphrase."
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(YourSecretsColors.Obsidian)
            .statusBarsPadding()
            .navigationBarsPadding()
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.SpaceBetween
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Spacer(Modifier.height(24.dp))
            Icon(
                imageVector = Icons.Default.Lock,
                contentDescription = null,
                tint = YourSecretsColors.Emerald,
                modifier = Modifier.size(36.dp)
            )
            Spacer(Modifier.height(12.dp))
            Text(
                text = "Unlock Vault",
                style = MaterialTheme.typography.headlineSmall,
                color = YourSecretsColors.TextPrimary
            )
            Text(
                text = "Argon2id + ML-KEM-1024 + X25519",
                style = MaterialTheme.typography.labelMedium,
                color = YourSecretsColors.TextSecondary
            )

            Spacer(Modifier.height(20.dp))

            if (cooldownMs > 0L) {
                val secs = (cooldownMs + 999L) / 1000L
                Text(
                    text = "Locked out for ${secs}s due to failed attempts",
                    color = YourSecretsColors.Amber,
                    style = MaterialTheme.typography.bodyMedium
                )
            } else if (statusMessage != null) {
                Text(
                    text = statusMessage!!,
                    color = YourSecretsColors.Crimson,
                    style = MaterialTheme.typography.bodyMedium
                )
            }
        }

        if (passphraseMode) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                OutlinedTextField(
                    value = input,
                    onValueChange = { input = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Master Passphrase") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        imeAction = ImeAction.Done
                    ),
                    keyboardActions = KeyboardActions(onDone = { submitSecret(input) })
                )
                Button(
                    onClick = { submitSecret(input) },
                    enabled = input.isNotEmpty() && !isUnlocking && cooldownMs <= 0L,
                    modifier = Modifier.fillMaxWidth().height(50.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = YourSecretsColors.Emerald)
                ) {
                    if (isUnlocking) {
                        CircularProgressIndicator(Modifier.size(20.dp), color = YourSecretsColors.Obsidian)
                    } else {
                        Text("Unlock", color = YourSecretsColors.Obsidian)
                    }
                }
            }
        } else {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(18.dp)
            ) {
                // PIN dot indicator
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    val dots = maxOf(6, input.length)
                    repeat(dots) { idx ->
                        val filled = idx < input.length
                        Box(
                            modifier = Modifier
                                .size(12.dp)
                                .clip(CircleShape)
                                .background(if (filled) YourSecretsColors.Emerald else YourSecretsColors.Border)
                        )
                    }
                }

                if (isUnlocking) {
                    CircularProgressIndicator(color = YourSecretsColors.Emerald)
                }

                val rows = listOf(
                    listOf("1", "2", "3"),
                    listOf("4", "5", "6"),
                    listOf("7", "8", "9"),
                    listOf("BIO", "0", "DEL")
                )

                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    rows.forEach { row ->
                        Row(horizontalArrangement = Arrangement.spacedBy(20.dp)) {
                            row.forEach { key ->
                                Box(
                                    modifier = Modifier
                                        .size(72.dp)
                                        .clip(CircleShape)
                                        .background(
                                            if (key == "BIO" && !canUseBio) {
                                                YourSecretsColors.Obsidian
                                            } else {
                                                YourSecretsColors.CardSurface
                                            }
                                        )
                                        .clickable(enabled = !isUnlocking && cooldownMs <= 0L) {
                                            when (key) {
                                                "BIO" -> if (canUseBio) triggerBiometricPrompt()
                                                "DEL" -> if (input.isNotEmpty()) input = input.dropLast(1)
                                                else -> if (input.length < 12) input += key
                                            }
                                        },
                                    contentAlignment = Alignment.Center
                                ) {
                                    when (key) {
                                        "BIO" -> if (canUseBio) {
                                            Icon(
                                                Icons.Default.Fingerprint,
                                                contentDescription = "Biometric unlock",
                                                tint = YourSecretsColors.Emerald,
                                                modifier = Modifier.size(30.dp)
                                            )
                                        }
                                        "DEL" -> Icon(
                                            Icons.AutoMirrored.Filled.Backspace,
                                            contentDescription = "Backspace",
                                            tint = YourSecretsColors.TextSecondary
                                        )
                                        else -> Text(
                                            text = key,
                                            fontSize = 26.sp,
                                            fontWeight = FontWeight.Medium,
                                            color = YourSecretsColors.TextPrimary
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                Button(
                    onClick = { submitSecret(input) },
                    enabled = input.length >= 4 && !isUnlocking && cooldownMs <= 0L,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(0.7f).height(48.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = YourSecretsColors.Emerald)
                ) {
                    Text("Unlock", color = YourSecretsColors.Obsidian)
                }
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.Center
        ) {
            TextButton(onClick = {
                passphraseMode = !passphraseMode
                input = ""
                statusMessage = null
            }) {
                Text(
                    text = if (passphraseMode) "Switch to PIN Keypad" else "Use Alphanumeric Passphrase",
                    color = YourSecretsColors.Sky
                )
            }
        }
    }
}
