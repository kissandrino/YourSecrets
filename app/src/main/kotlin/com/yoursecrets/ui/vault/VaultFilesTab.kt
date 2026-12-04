package com.yoursecrets.ui.vault

import android.graphics.BitmapFactory
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Image
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.yoursecrets.AppContainer
import com.yoursecrets.data.db.VaultFileEntity
import com.yoursecrets.security.VaultSessionState
import com.yoursecrets.ui.theme.YourSecretsColors
import kotlinx.coroutines.launch

@Composable
fun VaultFilesTab(
    container: AppContainer,
    session: VaultSessionState.Unlocked
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val files by session.db.vaultFileDao().observeAll().collectAsState(initial = emptyList())

    var statusMsg by remember { mutableStateOf<String?>(null) }
    var previewEntity by remember { mutableStateOf<VaultFileEntity?>(null) }
    var previewBytes by remember { mutableStateOf<ByteArray?>(null) }
    var pendingExportEntity by remember { mutableStateOf<VaultFileEntity?>(null) }

    val importLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            container.sessionManager.suppressNextBackgroundLock(30_000L)
            scope.launch {
                try {
                    val entity = session.fileStore.importFromUri(
                        context.contentResolver,
                        uri,
                        session.keys.fileWrapKey.borrow()
                    )
                    session.db.vaultFileDao().upsert(entity)
                    statusMsg = "Encrypted '${entity.originalName}' (${formatBytes(entity.sizeBytes)})"
                } catch (t: Throwable) {
                    statusMsg = "Import failed: ${t.message}"
                }
            }
        }
    }

    val exportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("*/*")
    ) { destUri ->
        val entity = pendingExportEntity
        pendingExportEntity = null
        if (destUri != null && entity != null) {
            scope.launch {
                try {
                    val out = context.contentResolver.openOutputStream(destUri)
                        ?: throw IllegalStateException("Cannot write destination URI")
                    out.use {
                        session.fileStore.decryptToStream(entity, session.keys.fileWrapKey.borrow(), it)
                    }
                    statusMsg = "Exported '${entity.originalName}'"
                } catch (t: Throwable) {
                    statusMsg = "Export failed: ${t.message}"
                }
            }
        }
    }

    Scaffold(
        containerColor = YourSecretsColors.Obsidian,
        floatingActionButton = {
            FloatingActionButton(
                onClick = {
                    container.sessionManager.suppressNextBackgroundLock(60_000L)
                    importLauncher.launch(arrayOf("*/*"))
                },
                containerColor = YourSecretsColors.Emerald,
                contentColor = YourSecretsColors.Obsidian
            ) {
                Icon(Icons.Default.Add, contentDescription = "Import Encrypted File")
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
            statusMsg?.let {
                Text(text = it, style = MaterialTheme.typography.bodyMedium, color = YourSecretsColors.Emerald)
            }

            if (files.isEmpty()) {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Icon(
                            Icons.Default.FolderOpen,
                            contentDescription = null,
                            tint = YourSecretsColors.TextSecondary,
                            modifier = Modifier.size(40.dp)
                        )
                        Spacer(Modifier.height(8.dp))
                        Text("Encrypted Media & File Vault", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "64 KiB chunked AES-256-GCM with per-file random FEKs",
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
                    items(files, key = { it.id }) { file ->
                        val isImage = file.mimeType.startsWith("image/")
                        Surface(
                            color = YourSecretsColors.CardSurface,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.clickable {
                                scope.launch {
                                    try {
                                        if (isImage || file.mimeType.startsWith("text/")) {
                                            val bytes = session.fileStore.decryptToBytes(
                                                file,
                                                session.keys.fileWrapKey.borrow()
                                            )
                                            previewEntity = file
                                            previewBytes = bytes
                                        } else {
                                            pendingExportEntity = file
                                            container.sessionManager.suppressNextBackgroundLock(60_000L)
                                            exportLauncher.launch(file.originalName)
                                        }
                                    } catch (t: Throwable) {
                                        statusMsg = "Unable to open: ${t.message}"
                                    }
                                }
                            }
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(14.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    imageVector = if (isImage) Icons.Default.Image else Icons.Default.Description,
                                    contentDescription = null,
                                    tint = YourSecretsColors.Sky
                                )
                                Spacer(Modifier.width(12.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = file.originalName,
                                        style = MaterialTheme.typography.titleMedium,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = "${formatBytes(file.sizeBytes)} · ${file.mimeType}",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = YourSecretsColors.TextSecondary,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                IconButton(onClick = {
                                    pendingExportEntity = file
                                    container.sessionManager.suppressNextBackgroundLock(60_000L)
                                    exportLauncher.launch(file.originalName)
                                }) {
                                    Icon(Icons.Default.Download, contentDescription = "Export", tint = YourSecretsColors.Emerald)
                                }
                                IconButton(onClick = {
                                    scope.launch {
                                        session.fileStore.secureDeleteBlob(file.blobFileName)
                                        session.db.vaultFileDao().deleteById(file.id)
                                    }
                                }) {
                                    Icon(Icons.Default.DeleteOutline, contentDescription = "Delete", tint = YourSecretsColors.TextSecondary)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    val entity = previewEntity
    val bytes = previewBytes
    if (entity != null && bytes != null) {
        AlertDialog(
            onDismissRequest = {
                bytes.fill(0)
                previewBytes = null
                previewEntity = null
            },
            containerColor = YourSecretsColors.CardSurface,
            title = { Text(entity.originalName, maxLines = 1, overflow = TextOverflow.Ellipsis) },
            text = {
                if (entity.mimeType.startsWith("image/")) {
                    val bmp = remember(bytes) {
                        BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap()
                    }
                    if (bmp != null) {
                        Image(
                            bitmap = bmp,
                            contentDescription = entity.originalName,
                            modifier = Modifier.fillMaxWidth().heightIn(max = 360.dp)
                        )
                    } else {
                        Text("Unsupported image format")
                    }
                } else {
                    Text(
                        text = String(bytes, Charsets.UTF_8),
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.heightIn(max = 320.dp).verticalScroll(rememberScrollState())
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    bytes.fill(0)
                    previewBytes = null
                    previewEntity = null
                }) {
                    Text("Close")
                }
            }
        )
    }
}

private fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024) return "%.1f KiB".format(kb)
    val mb = kb / 1024.0
    return "%.2f MiB".format(mb)
}
