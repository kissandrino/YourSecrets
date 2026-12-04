package com.yoursecrets.ui.vault

import android.content.Intent
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.yoursecrets.AppContainer
import com.yoursecrets.crypto.DuressAction
import com.yoursecrets.crypto.VaultBackupArchive
import com.yoursecrets.crypto.VaultProfileRole
import com.yoursecrets.hider.BackendStatus
import com.yoursecrets.hider.HideBackendType
import com.yoursecrets.security.AppDisguise
import com.yoursecrets.security.DisguiseManager
import com.yoursecrets.security.VaultSessionState
import com.yoursecrets.ui.theme.YourSecretsColors
import kotlinx.coroutines.launch
import rikka.shizuku.Shizuku

@Composable
fun SecuritySettingsTab(
    container: AppContainer,
    session: VaultSessionState.Unlocked
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val settings by container.securityPreferences.settings.collectAsState()

    var backendStatuses by remember { mutableStateOf<List<BackendStatus>>(emptyList()) }
    var statusMessage by remember { mutableStateOf<String?>(null) }

    var showChangeSecretDialog by remember { mutableStateOf(false) }
    var showDecoyDialog by remember { mutableStateOf(false) }
    var showPanicConfirm by remember { mutableStateOf(false) }
    var showExportPassphraseDialog by remember { mutableStateOf(false) }
    var pendingBackupPassphrase by remember { mutableStateOf<String?>(null) }
    var pendingImportPassphraseDialog by remember { mutableStateOf(false) }
    var pendingImportUri by remember { mutableStateOf<android.net.Uri?>(null) }

    fun refreshBackends() {
        scope.launch {
            backendStatuses = container.appHidingCoordinator.getAllBackendStatuses()
        }
    }

    LaunchedEffect(Unit) {
        refreshBackends()
    }

    DisposableEffect(Unit) {
        val listener = Shizuku.OnRequestPermissionResultListener { _, grantResult ->
            statusMessage = if (grantResult == PackageManager.PERMISSION_GRANTED) {
                "Shizuku permission granted!"
            } else {
                "Shizuku permission denied."
            }
            refreshBackends()
        }
        try {
            Shizuku.addRequestPermissionResultListener(listener)
        } catch (_: Throwable) {
        }
        onDispose {
            try {
                Shizuku.removeRequestPermissionResultListener(listener)
            } catch (_: Throwable) {
            }
        }
    }

    val createBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val pass = pendingBackupPassphrase
        pendingBackupPassphrase = null
        if (uri != null) {
            scope.launch {
                try {
                    val count = container.backupManager.exportToUri(
                        resolver = context.contentResolver,
                        destUri = uri,
                        db = session.db,
                        fileStore = session.fileStore,
                        fileWrapKey = session.keys.fileWrapKey.borrow(),
                        passphrase = pass?.toByteArray(Charsets.UTF_8),
                        recipientPublicKey = if (pass == null) session.pqPublicKey else null
                    )
                    statusMessage = "Exported $count item(s) to .ysvault archive."
                } catch (t: Throwable) {
                    statusMessage = "Backup export failed: ${t.message}"
                }
            }
        }
    }

    val openBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            scope.launch {
                try {
                    val mode = container.backupManager.peekArchiveMode(context.contentResolver, uri)
                    if (mode == VaultBackupArchive.MODE_PASSPHRASE_HYBRID_PQ) {
                        pendingImportUri = uri
                        pendingImportPassphraseDialog = true
                    } else {
                        val pub = session.pqPublicKey
                        val priv = session.pqPrivateKey
                        if (pub == null || priv == null) {
                            statusMessage = "Unlock with PIN/Passphrase (not biometrics) to decrypt PQ-key backups."
                        } else {
                            val (apps, notes, files) = container.backupManager.importFromUri(
                                resolver = context.contentResolver,
                                sourceUri = uri,
                                db = session.db,
                                fileStore = session.fileStore,
                                fileWrapKey = session.keys.fileWrapKey.borrow(),
                                passphrase = null,
                                recipientPublicKey = pub,
                                recipientPrivateKey = priv
                            )
                            statusMessage = "Restored $apps apps, $notes notes, $files files."
                        }
                    }
                } catch (t: Throwable) {
                    statusMessage = "Import failed: ${t.message}"
                }
            }
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp),
        contentPadding = PaddingValues(bottom = 32.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        statusMessage?.let { msg ->
            item {
                Text(msg, style = MaterialTheme.typography.bodyMedium, color = YourSecretsColors.Emerald)
            }
        }

        // 1. Hiding Engine Card
        item {
            SettingsCard("App Hiding Engine") {
                backendStatuses.forEach { st ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = st.type.label + if (st.active) " (ACTIVE)" else "",
                                style = MaterialTheme.typography.titleMedium,
                                color = if (st.active) YourSecretsColors.Emerald else YourSecretsColors.TextPrimary
                            )
                            Text(
                                text = st.detail,
                                style = MaterialTheme.typography.bodyMedium,
                                color = YourSecretsColors.TextSecondary
                            )
                        }
                    }
                }

                Spacer(Modifier.height(4.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = {
                        container.sessionManager.suppressNextBackgroundLock(30_000L)
                        context.startActivity(
                            container.appHidingCoordinator.buildDefaultLauncherSettingsIntent()
                                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        )
                    }) {
                        Text("Default Home")
                    }
                    OutlinedButton(onClick = {
                        if (container.shizukuBackend.isBinderAlive()) {
                            try {
                                Shizuku.requestPermission(1001)
                            } catch (t: Throwable) {
                                statusMessage = "Shizuku error: ${t.message}"
                            }
                        } else {
                            statusMessage = "Start Shizuku app first, then tap again."
                        }
                    }) {
                        Text("Shizuku Auth")
                    }
                    OutlinedButton(onClick = {
                        scope.launch {
                            container.rootBackend.probeRoot()
                            refreshBackends()
                        }
                    }) {
                        Text("Probe Root")
                    }
                }

                val dpmCmd = "adb shell dpm set-device-owner ${context.packageName}/com.yoursecrets.hider.YourSecretsDeviceAdminReceiver"
                Text(
                    text = "Device Owner ADB command (tap to copy):",
                    style = MaterialTheme.typography.labelMedium,
                    color = YourSecretsColors.TextSecondary
                )
                OutlinedButton(
                    onClick = {
                        container.secureClipboard.copySensitive("ADB Command", dpmCmd)
                        statusMessage = "Copied Device Owner ADB command."
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(dpmCmd, style = MaterialTheme.typography.labelMedium)
                }
            }
        }

        // 2. Authentication, Biometrics & Stealth
        item {
            SettingsCard("Authentication & Stealth") {
                if (session.role == VaultProfileRole.REAL) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Biometric Unlock (Class 3)", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "StrongBox/TEE Keystore sealing; requires PIN once after reboot",
                                style = MaterialTheme.typography.bodyMedium,
                                color = YourSecretsColors.TextSecondary
                            )
                        }
                        Switch(
                            checked = settings.biometricEnabled && container.biometricKeyManager.isBiometricEnrolledForVault(),
                            enabled = container.biometricKeyManager.isDeviceBiometricAvailable(),
                            onCheckedChange = { enable ->
                                if (!enable) {
                                    container.biometricKeyManager.invalidate()
                                    container.securityPreferences.setBiometricEnabled(false)
                                    statusMessage = "Biometric unlock disabled."
                                } else {
                                    val activity = context as? FragmentActivity
                                    if (activity == null) {
                                        statusMessage = "Activity context unavailable."
                                    } else {
                                        try {
                                            val cipher = container.biometricKeyManager.createEnrollCipher()
                                            val prompt = BiometricPrompt(
                                                activity,
                                                ContextCompat.getMainExecutor(activity),
                                                object : BiometricPrompt.AuthenticationCallback() {
                                                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                                                        val c = result.cryptoObject?.cipher ?: return
                                                        container.biometricKeyManager.saveSealedVmk(c, session.keys.vmk.borrow())
                                                        container.securityPreferences.setBiometricEnabled(true)
                                                        statusMessage = "Biometrics enrolled with Keystore."
                                                    }
                                                }
                                            )
                                            val info = BiometricPrompt.PromptInfo.Builder()
                                                .setTitle("Enroll Biometrics")
                                                .setSubtitle("Seal Vault Master Key in hardware Keystore")
                                                .setNegativeButtonText("Cancel")
                                                .build()
                                            prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
                                        } catch (t: Throwable) {
                                            statusMessage = "Biometric enrollment failed: ${t.message}"
                                        }
                                    }
                                }
                            }
                        )
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { showChangeSecretDialog = true }) {
                            Text("Change PIN / Passphrase")
                        }
                        OutlinedButton(onClick = { showDecoyDialog = true }) {
                            Text("Decoy / Duress")
                        }
                    }
                }

                Text("App Disguise (Launcher Icon)", style = MaterialTheme.typography.titleMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    AppDisguise.entries.forEach { d ->
                        FilterChip(
                            selected = settings.disguise == d,
                            onClick = {
                                DisguiseManager.applyDisguise(context, d)
                                container.securityPreferences.setDisguise(d)
                                statusMessage = "Disguise switched to ${d.displayName}."
                            },
                            label = { Text(d.displayName) }
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Show 'Vault' button on Home Launcher", style = MaterialTheme.typography.bodyMedium)
                    Switch(
                        checked = settings.showVaultPillOnHome,
                        onCheckedChange = { container.securityPreferences.setShowVaultPillOnHome(it) }
                    )
                }

                Text("Auto-Lock on Background", style = MaterialTheme.typography.titleMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(0 to "Immediate", 15 to "15s", 60 to "60s").forEach { (sec, label) ->
                        FilterChip(
                            selected = settings.autoLockSeconds == sec,
                            onClick = { container.securityPreferences.setAutoLockSeconds(sec) },
                            label = { Text(label) }
                        )
                    }
                }

                Text("Panic Wipe Failed-Attempt Threshold", style = MaterialTheme.typography.titleMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(0 to "Off", 5 to "5", 10 to "10", 15 to "15").forEach { (th, label) ->
                        FilterChip(
                            selected = settings.panicWipeThreshold == th,
                            onClick = { container.securityPreferences.setPanicWipeThreshold(th) },
                            label = { Text(label) }
                        )
                    }
                }

                Button(
                    onClick = { showPanicConfirm = true },
                    colors = ButtonDefaults.buttonColors(containerColor = YourSecretsColors.Crimson),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Manual Panic Wipe", color = YourSecretsColors.TextPrimary)
                }
            }
        }

        // 3. Post-Quantum Crypto & Backup Card
        item {
            SettingsCard("Post-Quantum Cryptography & Backups") {
                Text(
                    text = "Suite: ML-KEM-1024 (FIPS 203) + X25519 + HKDF-SHA-512 + Argon2id + AES-256-GCM + SQLCipher",
                    style = MaterialTheme.typography.bodyMedium,
                    color = YourSecretsColors.TextSecondary
                )
                session.pqPublicKey?.let { pub ->
                    val fp = pub.fingerprint(full = false)
                    Text("PQ Public Key Fingerprint:", style = MaterialTheme.typography.labelMedium)
                    Text(fp, style = MaterialTheme.typography.labelMedium, color = YourSecretsColors.Emerald)
                    OutlinedButton(onClick = {
                        container.secureClipboard.copySensitive("PQ Fingerprint", pub.fingerprint(full = true))
                        statusMessage = "Full SHA-256 PQ fingerprint copied."
                    }) {
                        Text("Copy Full PQ Fingerprint")
                    }
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { showExportPassphraseDialog = true },
                        colors = ButtonDefaults.buttonColors(containerColor = YourSecretsColors.Emerald)
                    ) {
                        Text("Export .ysvault", color = YourSecretsColors.Obsidian)
                    }
                    OutlinedButton(onClick = {
                        container.sessionManager.suppressNextBackgroundLock(60_000L)
                        openBackupLauncher.launch(arrayOf("*/*"))
                    }) {
                        Text("Import .ysvault")
                    }
                }
            }
        }
    }

    if (showChangeSecretDialog) {
        var curSecret by remember { mutableStateOf("") }
        var newSecret by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showChangeSecretDialog = false },
            containerColor = YourSecretsColors.CardSurface,
            title = { Text("Change PIN / Passphrase") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = curSecret,
                        onValueChange = { curSecret = it },
                        label = { Text("Current Secret") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true
                    )
                    OutlinedTextField(
                        value = newSecret,
                        onValueChange = { newSecret = it },
                        label = { Text("New Secret (min 6 chars)") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        scope.launch {
                            val res = container.sessionManager.changePrimarySecret(
                                curSecret.toByteArray(Charsets.UTF_8),
                                newSecret.toByteArray(Charsets.UTF_8)
                            )
                            statusMessage = if (res.isSuccess) "Primary secret updated." else "Change failed: ${res.exceptionOrNull()?.message}"
                            showChangeSecretDialog = false
                        }
                    },
                    enabled = curSecret.isNotEmpty() && newSecret.length >= 6
                ) { Text("Update") }
            },
            dismissButton = { TextButton(onClick = { showChangeSecretDialog = false }) { Text("Cancel") } }
        )
    }

    if (showDecoyDialog) {
        var decoyPin by remember { mutableStateOf("") }
        var action by remember { mutableStateOf(DuressAction.OPEN_DECOY) }
        AlertDialog(
            onDismissRequest = { showDecoyDialog = false },
            containerColor = YourSecretsColors.CardSurface,
            title = { Text("Configure Decoy / Duress PIN") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = decoyPin,
                        onValueChange = { decoyPin = it.filter { c -> c.isDigit() }.take(12) },
                        label = { Text("Decoy PIN (min 6 digits)") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        FilterChip(
                            selected = action == DuressAction.OPEN_DECOY,
                            onClick = { action = DuressAction.OPEN_DECOY },
                            label = { Text("Fake Vault") }
                        )
                        FilterChip(
                            selected = action == DuressAction.WIPE_REAL_AND_OPEN_DECOY,
                            onClick = { action = DuressAction.WIPE_REAL_AND_OPEN_DECOY },
                            label = { Text("Wipe Real") }
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        scope.launch {
                            container.sessionManager.configureDecoyVault(decoyPin.toByteArray(Charsets.UTF_8), action)
                            statusMessage = "Decoy/Duress PIN saved."
                            showDecoyDialog = false
                        }
                    },
                    enabled = decoyPin.length >= 6
                ) { Text("Save") }
            },
            dismissButton = {
                TextButton(onClick = {
                    scope.launch {
                        container.sessionManager.removeDecoyVault()
                        statusMessage = "Decoy slot removed."
                        showDecoyDialog = false
                    }
                }) { Text("Remove") }
            }
        )
    }

    if (showPanicConfirm) {
        AlertDialog(
            onDismissRequest = { showPanicConfirm = false },
            containerColor = YourSecretsColors.CardSurface,
            title = { Text("Confirm Panic Wipe", color = YourSecretsColors.Crimson) },
            text = { Text("This immediately shreds all vault keys, encrypted notes, hidden app records, and encrypted media blobs. This cannot be undone.") },
            confirmButton = {
                Button(
                    onClick = {
                        showPanicConfirm = false
                        scope.launch { container.sessionManager.executeManualPanicWipe() }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = YourSecretsColors.Crimson)
                ) { Text("Wipe Now") }
            },
            dismissButton = { TextButton(onClick = { showPanicConfirm = false }) { Text("Cancel") } }
        )
    }

    if (showExportPassphraseDialog) {
        var pass by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showExportPassphraseDialog = false },
            containerColor = YourSecretsColors.CardSurface,
            title = { Text("Export Post-Quantum Backup") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Leave passphrase blank to encrypt directly to this vault's ML-KEM-1024 + X25519 public key, or enter a portable backup passphrase.")
                    OutlinedTextField(
                        value = pass,
                        onValueChange = { pass = it },
                        label = { Text("Backup Passphrase (optional)") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true
                    )
                }
            },
            confirmButton = {
                Button(onClick = {
                    pendingBackupPassphrase = pass.takeIf { it.isNotEmpty() }
                    showExportPassphraseDialog = false
                    container.sessionManager.suppressNextBackgroundLock(60_000L)
                    createBackupLauncher.launch("YourSecrets_${System.currentTimeMillis()}.ysvault")
                }) { Text("Choose Location") }
            },
            dismissButton = { TextButton(onClick = { showExportPassphraseDialog = false }) { Text("Cancel") } }
        )
    }

    if (pendingImportPassphraseDialog) {
        var pass by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = {
                pendingImportPassphraseDialog = false
                pendingImportUri = null
            },
            containerColor = YourSecretsColors.CardSurface,
            title = { Text("Enter Backup Passphrase") },
            text = {
                OutlinedTextField(
                    value = pass,
                    onValueChange = { pass = it },
                    label = { Text("Passphrase") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true
                )
            },
            confirmButton = {
                Button(onClick = {
                    val uri = pendingImportUri
                    pendingImportPassphraseDialog = false
                    pendingImportUri = null
                    if (uri != null) {
                        scope.launch {
                            try {
                                val (apps, notes, files) = container.backupManager.importFromUri(
                                    resolver = context.contentResolver,
                                    sourceUri = uri,
                                    db = session.db,
                                    fileStore = session.fileStore,
                                    fileWrapKey = session.keys.fileWrapKey.borrow(),
                                    passphrase = pass.toByteArray(Charsets.UTF_8)
                                )
                                statusMessage = "Restored $apps apps, $notes notes, $files files."
                            } catch (t: Throwable) {
                                statusMessage = "Import failed: ${t.message}"
                            }
                        }
                    }
                }) { Text("Import") }
            },
            dismissButton = {
                TextButton(onClick = {
                    pendingImportPassphraseDialog = false
                    pendingImportUri = null
                }) { Text("Cancel") }
            }
        )
    }
}

@Composable
private fun SettingsCard(
    title: String,
    content: @Composable () -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = YourSecretsColors.CardSurface),
        shape = RoundedCornerShape(16.dp)
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(title, style = MaterialTheme.typography.headlineSmall, color = YourSecretsColors.TextPrimary)
            content()
        }
    }
}
