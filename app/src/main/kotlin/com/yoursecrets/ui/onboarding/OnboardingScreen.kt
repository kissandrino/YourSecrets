package com.yoursecrets.ui.onboarding

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.yoursecrets.AppContainer
import com.yoursecrets.crypto.DuressAction
import com.yoursecrets.ui.theme.YourSecretsColors
import kotlinx.coroutines.launch

@Composable
fun OnboardingScreen(
    container: AppContainer,
    onCompleted: () -> Unit
) {
    var usePassphrase by remember { mutableStateOf(false) }
    var secret by remember { mutableStateOf("") }
    var confirmSecret by remember { mutableStateOf("") }
    var showSecret by remember { mutableStateOf(false) }

    var enableDecoy by remember { mutableStateOf(false) }
    var decoyPin by remember { mutableStateOf("") }
    var duressAction by remember { mutableStateOf(DuressAction.OPEN_DECOY) }

    var errorText by remember { mutableStateOf<String?>(null) }
    var isCreating by remember { mutableStateOf(false) }
    var createdFingerprint by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(YourSecretsColors.Obsidian)
            .statusBarsPadding()
            .navigationBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                imageVector = Icons.Default.Shield,
                contentDescription = null,
                tint = YourSecretsColors.Emerald,
                modifier = Modifier.size(32.dp)
            )
            Spacer(Modifier.width(12.dp))
            Column {
                Text(
                    text = "YourSecrets",
                    style = MaterialTheme.typography.headlineSmall,
                    color = YourSecretsColors.TextPrimary
                )
                Text(
                    text = "Post-Quantum Hybrid Vault Setup",
                    style = MaterialTheme.typography.bodyMedium,
                    color = YourSecretsColors.TextSecondary
                )
            }
        }

        val fp = createdFingerprint
        if (fp != null) {
            Card(
                colors = CardDefaults.cardColors(containerColor = YourSecretsColors.CardSurface),
                shape = RoundedCornerShape(16.dp)
            ) {
                Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(
                        text = "Vault Initialized",
                        style = MaterialTheme.typography.headlineSmall,
                        color = YourSecretsColors.Emerald
                    )
                    Text(
                        text = "Sealed with Argon2id (64 MiB) + ML-KEM-1024 + X25519 + AES-256-GCM + SQLCipher.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = YourSecretsColors.TextSecondary
                    )
                    Text(
                        text = "PQ Public Key Fingerprint:",
                        style = MaterialTheme.typography.labelMedium,
                        color = YourSecretsColors.TextSecondary
                    )
                    Text(
                        text = fp,
                        style = MaterialTheme.typography.labelMedium,
                        color = YourSecretsColors.TextPrimary
                    )
                    Spacer(Modifier.height(8.dp))
                    Button(
                        onClick = onCompleted,
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(containerColor = YourSecretsColors.Emerald)
                    ) {
                        Text("Enter Vault", color = YourSecretsColors.Obsidian)
                    }
                }
            }
            return@Column
        }

        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            FilterChip(
                selected = !usePassphrase,
                onClick = {
                    usePassphrase = false
                    secret = ""
                    confirmSecret = ""
                },
                label = { Text("Numeric PIN (6–12)") }
            )
            FilterChip(
                selected = usePassphrase,
                onClick = {
                    usePassphrase = true
                    secret = ""
                    confirmSecret = ""
                },
                label = { Text("Passphrase (8+ chars)") }
            )
        }

        val keyboardType = if (usePassphrase) KeyboardType.Password else KeyboardType.NumberPassword
        val visual = if (showSecret) VisualTransformation.None else PasswordVisualTransformation()

        OutlinedTextField(
            value = secret,
            onValueChange = { input ->
                secret = if (usePassphrase) input else input.filter { it.isDigit() }.take(12)
                errorText = null
            },
            modifier = Modifier.fillMaxWidth(),
            label = { Text(if (usePassphrase) "Master Passphrase" else "Master PIN (min 6 digits)") },
            singleLine = true,
            visualTransformation = visual,
            keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
            trailingIcon = {
                IconButton(onClick = { showSecret = !showSecret }) {
                    Icon(
                        imageVector = if (showSecret) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                        contentDescription = "Toggle visibility"
                    )
                }
            }
        )

        OutlinedTextField(
            value = confirmSecret,
            onValueChange = { input ->
                confirmSecret = if (usePassphrase) input else input.filter { it.isDigit() }.take(12)
                errorText = null
            },
            modifier = Modifier.fillMaxWidth(),
            label = { Text(if (usePassphrase) "Confirm Passphrase" else "Confirm PIN") },
            singleLine = true,
            visualTransformation = visual,
            keyboardOptions = KeyboardOptions(keyboardType = keyboardType)
        )

        Card(
            colors = CardDefaults.cardColors(containerColor = YourSecretsColors.CardSurface),
            shape = RoundedCornerShape(14.dp)
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Decoy / Duress PIN", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "Optional secondary PIN opening a plausible fake vault or wiping real data",
                            style = MaterialTheme.typography.bodyMedium,
                            color = YourSecretsColors.TextSecondary
                        )
                    }
                    Switch(checked = enableDecoy, onCheckedChange = { enableDecoy = it })
                }

                if (enableDecoy) {
                    OutlinedTextField(
                        value = decoyPin,
                        onValueChange = { decoyPin = it.filter { c -> c.isDigit() }.take(12) },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Decoy PIN (min 6 digits, distinct from primary)") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword)
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = duressAction == DuressAction.OPEN_DECOY,
                            onClick = { duressAction = DuressAction.OPEN_DECOY },
                            label = { Text("Fake Vault") }
                        )
                        FilterChip(
                            selected = duressAction == DuressAction.WIPE_REAL_AND_OPEN_DECOY,
                            onClick = { duressAction = DuressAction.WIPE_REAL_AND_OPEN_DECOY },
                            label = { Text("Wipe Real + Fake") }
                        )
                    }
                }
            }
        }

        errorText?.let {
            Text(text = it, color = YourSecretsColors.Crimson, style = MaterialTheme.typography.bodyMedium)
        }

        Button(
            onClick = {
                val minLen = if (usePassphrase) 8 else 6
                if (secret.length < minLen) {
                    errorText = "Primary secret must be at least $minLen characters."
                    return@Button
                }
                if (secret != confirmSecret) {
                    errorText = "Secrets do not match."
                    return@Button
                }
                if (enableDecoy) {
                    if (decoyPin.length < 6) {
                        errorText = "Decoy PIN must be at least 6 digits."
                        return@Button
                    }
                    if (decoyPin == secret) {
                        errorText = "Decoy PIN must differ from primary secret."
                        return@Button
                    }
                }
                isCreating = true
                scope.launch {
                    try {
                        val unlocked = container.sessionManager.initializeVault(
                            secret.toByteArray(Charsets.UTF_8)
                        )
                        if (enableDecoy) {
                            container.sessionManager.configureDecoyVault(
                                decoyPin.toByteArray(Charsets.UTF_8),
                                duressAction
                            )
                        }
                        createdFingerprint = unlocked.pqPublicKey?.fingerprint(full = false) ?: "Verified"
                    } catch (t: Throwable) {
                        errorText = "Initialization failed: ${t.message}"
                    } finally {
                        isCreating = false
                    }
                }
            },
            enabled = !isCreating,
            modifier = Modifier.fillMaxWidth().height(52.dp),
            colors = ButtonDefaults.buttonColors(containerColor = YourSecretsColors.Emerald)
        ) {
            if (isCreating) {
                CircularProgressIndicator(
                    modifier = Modifier.size(20.dp),
                    color = YourSecretsColors.Obsidian,
                    strokeWidth = 2.dp
                )
                Spacer(Modifier.width(10.dp))
                Text("Generating ML-KEM-1024 + X25519 Keys...", color = YourSecretsColors.Obsidian)
            } else {
                Text("Create Post-Quantum Vault", color = YourSecretsColors.Obsidian)
            }
        }
    }
}
