package com.lanxfer.ui

import com.lanxfer.discovery.PeerInfo
import com.lanxfer.discovery.WifiBandDiagnostics
import java.util.Locale

enum class TransferPhase {
    IDLE,
    DISCOVERING,
    TRANSFERRING,
    COMPLETED,
    ERROR,
}

data class TransferProgress(
    val fileName: String,
    val bytesTransferred: Long,
    val totalBytes: Long,
    val speedMBps: Double,
    val activeStreams: Int,
) {
    val progressFraction: Float
        get() = if (totalBytes <= 0L) {
            0f
        } else {
            (bytesTransferred.toDouble() / totalBytes.toDouble()).toFloat().coerceIn(0f, 1f)
        }

    val speedLabel: String
        get() = String.format(Locale.US, "%.1f MB/s", speedMBps.coerceAtLeast(0.0))
}

data class TransferUiState(
    val wifiBand: WifiBandDiagnostics = WifiBandDiagnostics(
        frequencyMhz = null,
        is5Ghz = false,
        warning = "Checking Wi-Fi band...",
    ),
    val isVpnActive: Boolean = false,
    val isVpnLockdownSuspected: Boolean = false,
    val peers: List<PeerInfo> = emptyList(),
    val selectedPeer: PeerInfo? = null,
    val pairingPin: String? = null,
    val pairedFingerprints: Set<String> = emptySet(),
    val pendingPairingPeer: PeerInfo? = null,
    val pendingPairingPin: String? = null,
    val phase: TransferPhase = TransferPhase.IDLE,
    val isReceiving: Boolean = false,
    val receivePort: Int? = null,
    val progress: TransferProgress? = null,
    val errorMessage: String? = null,
)

/**
 * Computes real-time transfer throughput in MB/s (1 MB = 1,048,576 bytes).
 */
object TransferSpeedMeter {
    private const val BYTES_PER_MIB = 1024.0 * 1024.0

    fun calculateMBps(bytesDelta: Long, elapsedMillis: Long): Double {
        if (bytesDelta <= 0L || elapsedMillis <= 0L) {
            return 0.0
        }
        val elapsedSeconds = elapsedMillis / 1000.0
        return (bytesDelta / BYTES_PER_MIB) / elapsedSeconds
    }
}
