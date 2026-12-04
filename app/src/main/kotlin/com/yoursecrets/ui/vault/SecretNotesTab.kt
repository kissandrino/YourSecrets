package com.yoursecrets.ui.vault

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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.NoteAlt
import androidx.compose.material.icons.filled.PushPin
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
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
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.yoursecrets.AppContainer
import com.yoursecrets.data.db.SecretNoteEntity
import com.yoursecrets.security.VaultSessionState
import com.yoursecrets.ui.theme.YourSecretsColors
import kotlinx.coroutines.launch
import java.util.UUID

@Composable
fun SecretNotesTab(
    container: AppContainer,
    session: VaultSessionState.Unlocked
) {
    val notes by session.db.secretNoteDao().observeAll().collectAsState(initial = emptyList())
    var search by remember { mutableStateOf("") }
    var editingNote by remember { mutableStateOf<SecretNoteEntity?>(null) }
    var showEditor by remember { mutableStateOf(false) }
    var copiedBanner by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    val filtered = remember(notes, search) {
        if (search.isBlank()) notes
        else notes.filter {
            it.title.contains(search, ignoreCase = true) ||
                it.content.contains(search, ignoreCase = true)
        }
    }

    Scaffold(
        containerColor = YourSecretsColors.Obsidian,
        floatingActionButton = {
            FloatingActionButton(
                onClick = {
                    editingNote = null
                    showEditor = true
                },
                containerColor = YourSecretsColors.Emerald,
                contentColor = YourSecretsColors.Obsidian
            ) {
                Icon(Icons.Default.Add, contentDescription = "New Note")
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
            OutlinedTextField(
                value = search,
                onValueChange = { search = it },
                modifier = Modifier.fillMaxWidth(),
                placeholder = { Text("Search encrypted notes...") },
                singleLine = true,
                shape = RoundedCornerShape(12.dp)
            )

            if (copiedBanner) {
                Text(
                    text = "Copied securely (auto-clears clipboard in 30s)",
                    style = MaterialTheme.typography.labelMedium,
                    color = YourSecretsColors.Emerald
                )
            }

            if (filtered.isEmpty()) {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Icon(
                            Icons.Default.NoteAlt,
                            contentDescription = null,
                            tint = YourSecretsColors.TextSecondary,
                            modifier = Modifier.size(40.dp)
                        )
                        Spacer(Modifier.height(8.dp))
                        Text("No secret notes", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "Stored inside AES-256 SQLCipher encrypted DB",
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
                    items(filtered, key = { it.id }) { note ->
                        Surface(
                            color = YourSecretsColors.CardSurface,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.clickable {
                                editingNote = note
                                showEditor = true
                            }
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(14.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        if (note.isPinned) {
                                            Icon(
                                                Icons.Default.PushPin,
                                                contentDescription = null,
                                                tint = YourSecretsColors.Emerald,
                                                modifier = Modifier.size(14.dp).padding(end = 4.dp)
                                            )
                                        }
                                        Text(
                                            text = note.title.ifBlank { "Untitled" },
                                            style = MaterialTheme.typography.titleMedium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                    Text(
                                        text = note.content,
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = YourSecretsColors.TextSecondary,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                IconButton(onClick = {
                                    container.secureClipboard.copySensitive(note.title, note.content)
                                    copiedBanner = true
                                }) {
                                    Icon(Icons.Default.ContentCopy, contentDescription = "Copy", tint = YourSecretsColors.Sky)
                                }
                                IconButton(onClick = {
                                    scope.launch { session.db.secretNoteDao().deleteById(note.id) }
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

    if (showEditor) {
        NoteEditorDialog(
            initial = editingNote,
            onDismiss = { showEditor = false },
            onSave = { title, body, pinned ->
                scope.launch {
                    val now = System.currentTimeMillis()
                    val entity = editingNote?.copy(
                        title = title,
                        content = body,
                        isPinned = pinned,
                        updatedAt = now
                    ) ?: SecretNoteEntity(
                        id = UUID.randomUUID().toString(),
                        title = title,
                        content = body,
                        isPinned = pinned,
                        createdAt = now,
                        updatedAt = now
                    )
                    session.db.secretNoteDao().upsert(entity)
                    showEditor = false
                }
            }
        )
    }
}

@Composable
private fun NoteEditorDialog(
    initial: SecretNoteEntity?,
    onDismiss: () -> Unit,
    onSave: (title: String, body: String, pinned: Boolean) -> Unit
) {
    var title by remember { mutableStateOf(initial?.title ?: "") }
    var body by remember { mutableStateOf(initial?.content ?: "") }
    var pinned by remember { mutableStateOf(initial?.isPinned ?: false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = YourSecretsColors.CardSurface,
        title = { Text(if (initial == null) "New Secret Note" else "Edit Secret Note") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = title,
                    onValueChange = { title = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Title") },
                    singleLine = true
                )
                OutlinedTextField(
                    value = body,
                    onValueChange = { body = it },
                    modifier = Modifier.fillMaxWidth().height(160.dp),
                    label = { Text("Secret Content") }
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Pin to top")
                    Switch(checked = pinned, onCheckedChange = { pinned = it })
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onSave(title.trim(), body, pinned) },
                enabled = title.isNotBlank() || body.isNotBlank(),
                colors = ButtonDefaults.buttonColors(containerColor = YourSecretsColors.Emerald)
            ) {
                Text("Save", color = YourSecretsColors.Obsidian)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}
