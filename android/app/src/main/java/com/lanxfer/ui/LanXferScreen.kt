package com.lanxfer.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.lanxfer.discovery.PeerInfo
import com.lanxfer.discovery.WifiBandDiagnostics

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LanXferScreen(
    uiState: TransferUiState,
    onSelectPeer: (PeerInfo) -> Unit,
    onToggleDiscovery: () -> Unit = {},
    onToggleReceive: () -> Unit = {},
    onSendFileClick: () -> Unit = {},
    onSendMultipleClick: () -> Unit = {},
    onConfirmPairing: () -> Unit = {},
    onDismissPairing: () -> Unit = {},
    onOpenVpnSettings: () -> Unit = {},
    modifier: Modifier = Modifier,
) {
    val pendingPeer = uiState.pendingPairingPeer
    val pendingPin = uiState.pendingPairingPin
    if (pendingPeer != null && pendingPin != null) {
        val formattedPin = if (pendingPin.length == 6) {
            "${pendingPin.substring(0, 3)} ${pendingPin.substring(3, 6)}"
        } else {
            pendingPin
        }
        AlertDialog(
            onDismissRequest = onDismissPairing,
            title = { Text("Verify Pairing PIN") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "Confirm that ${pendingPeer.txt.deviceName} (${pendingPeer.hostAddress.hostAddress}:${pendingPeer.port}) shows the same 6-digit PIN:",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Text(
                        text = formattedPin,
                        style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.Bold,
                    )
                }
            },
            confirmButton = {
                Button(onClick = onConfirmPairing) {
                    Text("Confirm & Trust")
                }
            },
            dismissButton = {
                TextButton(onClick = onDismissPairing) {
                    Text("Cancel")
                }
            },
        )
    }
    Scaffold(
        modifier = modifier.fillMaxSize(),
        topBar = {
            TopAppBar(title = { Text("LANXfer") })
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            WifiBandBanner(uiState.wifiBand)

            if (uiState.isVpnActive || uiState.isVpnLockdownSuspected) {
                VpnWarningBanner(
                    lockdownSuspected = uiState.isVpnLockdownSuspected,
                    onOpenVpnSettings = onOpenVpnSettings,
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                val isDiscovering = uiState.phase == TransferPhase.DISCOVERING
                Button(
                    onClick = onToggleDiscovery,
                    modifier = Modifier.weight(1f),
                    enabled = uiState.phase != TransferPhase.TRANSFERRING,
                ) {
                    Text(if (isDiscovering) "Stop Scan" else "Discover Peers")
                }

                OutlinedButton(
                    onClick = onToggleReceive,
                    modifier = Modifier.weight(1f),
                ) {
                    val receiveLabel = if (uiState.isReceiving) {
                        val portSuffix = uiState.receivePort?.let { " (:$it)" } ?: ""
                        "Stop Server$portSuffix"
                    } else {
                        "Receive Mode"
                    }
                    Text(receiveLabel)
                }
            }

            uiState.pairingPin?.let { pin ->
                PairingPinCard(pin = pin)
            }

            if (uiState.progress != null || uiState.errorMessage != null) {
                TransferProgressCard(
                    phase = uiState.phase,
                    progress = uiState.progress,
                    errorMessage = uiState.errorMessage,
                )
            }

            Text(
                text = "Nearby Peers (${uiState.peers.size})",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )

            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(uiState.peers, key = { it.serviceName }) { peer ->
                    val isSelected = uiState.selectedPeer?.serviceName == peer.serviceName
                    PeerRow(
                        peer = peer,
                        selected = isSelected,
                        onClick = { onSelectPeer(peer) },
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                val canSend = uiState.selectedPeer != null &&
                    uiState.phase != TransferPhase.TRANSFERRING
                Button(
                    onClick = onSendFileClick,
                    modifier = Modifier.weight(1f),
                    enabled = canSend,
                ) {
                    Text("Send File")
                }
                OutlinedButton(
                    onClick = onSendMultipleClick,
                    modifier = Modifier.weight(1f),
                    enabled = canSend,
                ) {
                    Text("Send Multiple (TAR)")
                }
            }
        }
    }
}

@Composable
private fun VpnWarningBanner(
    lockdownSuspected: Boolean,
    onOpenVpnSettings: () -> Unit,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.errorContainer,
            contentColor = MaterialTheme.colorScheme.onErrorContainer,
        ),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = if (lockdownSuspected) {
                    "\"Block connections without VPN\" Terdeteksi"
                } else {
                    "VPN Aktif — Koneksi LAN Bisa Terblokir"
                },
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
            )
            Text(
                text = if (lockdownSuspected) {
                    "Koneksi LAN ditolak OS (EACCES/EPERM) meskipun VPN sedang mati/dijeda (Trusted Network).\n" +
                        "Buka Pengaturan VPN Android → ketuk ikon gerigi (⚙️) → matikan 'Block connections without VPN'."
                } else {
                    "Agar transfer tetap jalan tanpa mematikan VPN:\n" +
                        "• Split-Tunnel / Bypass Apps: tambahkan LANXfer ke daftar Bypass di aplikasi VPN.\n" +
                        "• Allow LAN: aktifkan opsi Allow LAN / Local Network di pengaturan VPN.\n" +
                        "• Android VPN Settings: pastikan 'Block connections without VPN' tidak aktif."
                },
                style = MaterialTheme.typography.bodySmall,
            )
            OutlinedButton(onClick = onOpenVpnSettings) {
                Text("Buka Pengaturan VPN")
            }
        }
    }
}

@Composable
private fun WifiBandBanner(diag: WifiBandDiagnostics) {
    val containerColor = if (diag.is5Ghz) {
        MaterialTheme.colorScheme.primaryContainer
    } else {
        MaterialTheme.colorScheme.errorContainer
    }
    val contentColor = if (diag.is5Ghz) {
        MaterialTheme.colorScheme.onPrimaryContainer
    } else {
        MaterialTheme.colorScheme.onErrorContainer
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = containerColor,
            contentColor = contentColor,
        ),
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            val freqLabel = diag.frequencyMhz?.let { "$it MHz" } ?: "Unknown"
            val title = if (diag.is5Ghz) {
                "Wi-Fi 5 GHz Optimal ($freqLabel)"
            } else {
                "2.4 GHz / Sub-optimal Band ($freqLabel)"
            }
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
            )
            diag.warning?.let { warning ->
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = warning,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
    }
}

@Composable
private fun PairingPinCard(pin: String) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text("Pairing PIN", style = MaterialTheme.typography.bodyMedium)
            Text(
                text = pin,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
            )
        }
    }
}

@Composable
private fun TransferProgressCard(
    phase: TransferPhase,
    progress: TransferProgress?,
    errorMessage: String?,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (errorMessage != null) {
                Text(
                    text = "Transfer Error: $errorMessage",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            if (progress != null) {
                Text(
                    text = "${progress.fileName} (${phase.name})",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
                LinearProgressIndicator(
                    progress = { progress.progressFraction },
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = "${(progress.progressFraction * 100).toInt()}%",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Text(
                        text = "${progress.speedLabel} • ${progress.activeStreams} stream(s)",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }
        }
    }
}

@Composable
private fun PeerRow(
    peer: PeerInfo,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val colors = if (selected) {
        CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer)
    } else {
        CardDefaults.cardColors()
    }
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        colors = colors,
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(
                text = peer.txt.deviceName,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                text = "${peer.hostAddress.hostAddress}:${peer.port} • ${peer.txt.os}",
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}
