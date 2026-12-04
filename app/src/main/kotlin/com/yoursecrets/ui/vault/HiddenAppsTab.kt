package com.yoursecrets.ui.vault

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.yoursecrets.AppContainer
import com.yoursecrets.data.db.HiddenAppEntity
import com.yoursecrets.hider.HideBackendType
import com.yoursecrets.hider.PackageSafetyGuard
import com.yoursecrets.security.VaultSessionState
import com.yoursecrets.ui.launcher.AppIconCache
import com.yoursecrets.ui.launcher.LaunchableApp
import com.yoursecrets.ui.theme.YourSecretsColors
import kotlinx.coroutines.launch

@Composable
fun HiddenAppsTab(
    container: AppContainer,
    session: VaultSessionState.Unlocked
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val iconCache = remember { AppIconCache(context) }

    val hiddenApps by session.db.hiddenAppDao().observeAll().collectAsState(initial = emptyList())
    val tempUnhidden by container.appHidingCoordinator.temporarilyUnhidden.collectAsState()
    var activeBackend by remember { mutableStateOf(HideBackendType.LAUNCHER_ONLY) }
    var showPicker by remember { mutableStateOf(false) }
    var statusBanner by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(Unit) {
        activeBackend = container.appHidingCoordinator.resolveActiveBackendType()
    }

    Scaffold(
        containerColor = YourSecretsColors.Obsidian,
        floatingActionButton = {
            FloatingActionButton(
                onClick = { showPicker = true },
                containerColor = YourSecretsColors.Emerald,
                contentColor = YourSecretsColors.Obsidian
            ) {
                Icon(Icons.Default.Add, contentDescription = "Hide App")
            }
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            // Active hiding engine badge
            Card(
                colors = CardDefaults.cardColors(containerColor = YourSecretsColors.CardSurface),
                shape = RoundedCornerShape(14.dp)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = "Engine: ${activeBackend.label}",
                        style = MaterialTheme.typography.titleMedium,
                        color = YourSecretsColors.Emerald
                    )
                    Text(
                        text = activeBackend.scopeDescription,
                        style = MaterialTheme.typography.bodyMedium,
                        color = YourSecretsColors.TextSecondary
                    )
                }
            }

            if (tempUnhidden.isNotEmpty()) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = YourSecretsColors.AmberContainer),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "${tempUnhidden.size} hidden app(s) temporarily active",
                            style = MaterialTheme.typography.bodyMedium,
                            color = YourSecretsColors.Amber,
                            modifier = Modifier.weight(1f)
                        )
                        Button(
                            onClick = { scope.launch { container.appHidingCoordinator.rehideAllTemporary() } },
                            colors = ButtonDefaults.buttonColors(containerColor = YourSecretsColors.Amber)
                        ) {
                            Text("Re-hide All", color = YourSecretsColors.Obsidian)
                        }
                    }
                }
            }

            statusBanner?.let {
                Text(text = it, style = MaterialTheme.typography.bodyMedium, color = YourSecretsColors.Amber)
            }

            if (hiddenApps.isEmpty()) {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Icon(
                            Icons.Default.VisibilityOff,
                            contentDescription = null,
                            tint = YourSecretsColors.TextSecondary,
                            modifier = Modifier.size(40.dp)
                        )
                        Spacer(Modifier.height(8.dp))
                        Text("No hidden apps yet", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "Tap + to hide apps from home screen & drawer",
                            style = MaterialTheme.typography.bodyMedium,
                            color = YourSecretsColors.TextSecondary
                        )
                    }
                }
            } else {
                LazyColumn(
                    contentPadding = PaddingValues(bottom = 84.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    items(hiddenApps, key = { it.packageName }) { app ->
                        HiddenAppCard(
                            app = app,
                            iconCache = iconCache,
                            onLaunch = {
                                scope.launch {
                                    val res = container.appHidingCoordinator.launchHiddenApp(app)
                                    res.onFailure { statusBanner = it.message }
                                }
                            },
                            onUnhide = {
                                scope.launch {
                                    container.appHidingCoordinator.unhideApp(app)
                                }
                            }
                        )
                    }
                }
            }
        }
    }

    if (showPicker) {
        HideAppPickerDialog(
            container = container,
            iconCache = iconCache,
            alreadyHidden = hiddenApps.map { it.packageName }.toSet(),
            onDismiss = { showPicker = false },
            onSelect = { selected ->
                scope.launch {
                    val res = container.appHidingCoordinator.hideApp(selected.packageName, selected.label)
                    res.onFailure { statusBanner = it.message }
                    showPicker = false
                }
            }
        )
    }
}

@Composable
private fun HiddenAppCard(
    app: HiddenAppEntity,
    iconCache: AppIconCache,
    onLaunch: () -> Unit,
    onUnhide: () -> Unit
) {
    val icon by produceState<ImageBitmap?>(initialValue = null, app.packageName) {
        value = iconCache.getIcon(app.packageName)
    }

    Surface(
        color = YourSecretsColors.CardSurface,
        shape = RoundedCornerShape(14.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(42.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(YourSecretsColors.ElevatedSurface),
                contentAlignment = Alignment.Center
            ) {
                val bmp = icon
                if (bmp != null) {
                    Image(bitmap = bmp, contentDescription = app.displayLabel, modifier = Modifier.size(38.dp))
                } else {
                    Text(app.displayLabel.take(1).uppercase(), color = YourSecretsColors.TextSecondary)
                }
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = app.displayLabel,
                    style = MaterialTheme.typography.titleMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "${app.hideMode} · ${app.packageName}",
                    style = MaterialTheme.typography.labelMedium,
                    color = YourSecretsColors.TextSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            IconButton(onClick = onLaunch) {
                Icon(Icons.Default.PlayArrow, contentDescription = "Launch", tint = YourSecretsColors.Emerald)
            }
            IconButton(onClick = onUnhide) {
                Icon(Icons.Default.DeleteOutline, contentDescription = "Unhide", tint = YourSecretsColors.TextSecondary)
            }
        }
    }
}

@Composable
private fun HideAppPickerDialog(
    container: AppContainer,
    iconCache: AppIconCache,
    alreadyHidden: Set<String>,
    onDismiss: () -> Unit,
    onSelect: (LaunchableApp) -> Unit
) {
    val context = LocalContext.current
    var apps by remember { mutableStateOf<List<LaunchableApp>>(emptyList()) }
    var query by remember { mutableStateOf("") }
    var showSystem by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        val imes = PackageSafetyGuard.getActiveImePackages(context)
        apps = iconCache.loadLaunchableApps(includeSelf = false)
            .filterNot { it.packageName in alreadyHidden }
            .filterNot { PackageSafetyGuard.isProtectedPackage(it.packageName, context.packageName, imes) }
    }

    val filtered = remember(apps, query, showSystem) {
        apps.filter { app ->
            (showSystem || !app.isSystemApp) &&
                (query.isBlank() || app.label.contains(query, ignoreCase = true) ||
                    app.packageName.contains(query, ignoreCase = true))
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = YourSecretsColors.CardSurface,
        title = { Text("Select App to Hide") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("Search installed apps...") },
                    singleLine = true
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Include system apps", style = MaterialTheme.typography.bodyMedium)
                    Switch(checked = showSystem, onCheckedChange = { showSystem = it })
                }
                LazyColumn(modifier = Modifier.height(320.dp)) {
                    items(filtered, key = { it.packageName }) { app ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .clickable { onSelect(app) }
                                .padding(vertical = 10.dp, horizontal = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(app.label, style = MaterialTheme.typography.titleMedium)
                                Text(
                                    app.packageName,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = YourSecretsColors.TextSecondary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Close") }
        }
    )
}
