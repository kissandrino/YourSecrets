package com.yoursecrets.ui.vault

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.NoteAlt
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import com.yoursecrets.AppContainer
import com.yoursecrets.crypto.VaultProfileRole
import com.yoursecrets.security.VaultSessionState
import com.yoursecrets.ui.theme.YourSecretsColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultHomeScreen(
    container: AppContainer,
    session: VaultSessionState.Unlocked
) {
    var selectedTab by remember { mutableIntStateOf(0) }

    val tabs = listOf(
        "Apps" to Icons.Default.Apps,
        "Notes" to Icons.Default.NoteAlt,
        "Files" to Icons.Default.Folder,
        "Security" to Icons.Default.Security
    )

    Scaffold(
        containerColor = YourSecretsColors.Obsidian,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = YourSecretsColors.Obsidian,
                    titleContentColor = YourSecretsColors.TextPrimary
                ),
                title = {
                    Column {
                        Text(
                            text = if (session.role == VaultProfileRole.DECOY) "YourSecrets" else "YourSecrets Vault",
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            text = "ML-KEM-1024 + X25519 Active",
                            style = MaterialTheme.typography.labelMedium,
                            color = YourSecretsColors.Emerald
                        )
                    }
                },
                actions = {
                    IconButton(onClick = { container.sessionManager.lock(immediate = true) }) {
                        Icon(
                            Icons.Default.Lock,
                            contentDescription = "Lock Vault",
                            tint = YourSecretsColors.Emerald
                        )
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar(containerColor = YourSecretsColors.CardSurface) {
                tabs.forEachIndexed { index, (label, icon) ->
                    NavigationBarItem(
                        selected = selectedTab == index,
                        onClick = { selectedTab = index },
                        icon = { Icon(icon, contentDescription = label) },
                        label = { Text(label) }
                    )
                }
            }
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            when (selectedTab) {
                0 -> HiddenAppsTab(container, session)
                1 -> SecretNotesTab(container, session)
                2 -> VaultFilesTab(container, session)
                3 -> SecuritySettingsTab(container, session)
            }
        }
    }
}
