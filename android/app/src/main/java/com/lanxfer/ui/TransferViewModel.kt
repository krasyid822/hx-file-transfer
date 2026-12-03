package com.lanxfer.ui

import androidx.lifecycle.ViewModel
import com.lanxfer.discovery.PeerInfo
import com.lanxfer.discovery.WifiBandDiagnostics
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

class TransferViewModel : ViewModel() {
    private val _uiState = MutableStateFlow(TransferUiState())
    val uiState: StateFlow<TransferUiState> = _uiState.asStateFlow()

    fun updateWifiDiagnostics(diag: WifiBandDiagnostics) {
        _uiState.update { it.copy(wifiBand = diag) }
    }

    fun updateVpnStatus(active: Boolean) {
        _uiState.update { it.copy(isVpnActive = active) }
    }

    fun setVpnLockdownSuspected(suspected: Boolean) {
        _uiState.update { it.copy(isVpnLockdownSuspected = suspected) }
    }

    fun updatePeers(peers: List<PeerInfo>) {
        _uiState.update { current ->
            val selected = current.selectedPeer?.let { prev ->
                peers.firstOrNull { it.serviceName == prev.serviceName }
            }
            current.copy(peers = peers, selectedPeer = selected)
        }
    }

    fun selectPeer(peer: PeerInfo?) {
        _uiState.update { it.copy(selectedPeer = peer) }
    }

    fun setPairingPin(pin: String?) {
        _uiState.update { it.copy(pairingPin = pin) }
    }

    fun isPeerPaired(fingerprint: String): Boolean {
        if (fingerprint.isBlank()) return true
        return fingerprint.lowercase() in _uiState.value.pairedFingerprints
    }

    fun requestPairingConfirmation(peer: PeerInfo, pin: String) {
        _uiState.update {
            it.copy(
                pendingPairingPeer = peer,
                pendingPairingPin = pin,
            )
        }
    }

    fun confirmPairing() {
        _uiState.update { current ->
            val fp = current.pendingPairingPeer?.txt?.fingerprint?.lowercase().orEmpty()
            val updated = if (fp.isNotBlank()) current.pairedFingerprints + fp else current.pairedFingerprints
            current.copy(
                pairedFingerprints = updated,
                pendingPairingPeer = null,
                pendingPairingPin = null,
            )
        }
    }

    fun dismissPairing() {
        _uiState.update {
            it.copy(
                pendingPairingPeer = null,
                pendingPairingPin = null,
            )
        }
    }

    fun setDiscovering(discovering: Boolean) {
        _uiState.update { current ->
            val nextPhase = if (discovering) TransferPhase.DISCOVERING else TransferPhase.IDLE
            current.copy(phase = nextPhase, errorMessage = null)
        }
    }

    fun setReceiving(receiving: Boolean, port: Int? = null) {
        _uiState.update { current ->
            current.copy(isReceiving = receiving, receivePort = if (receiving) port else null)
        }
    }

    fun onTransferStarted(fileName: String, totalBytes: Long, activeStreams: Int) {
        _uiState.update {
            it.copy(
                phase = TransferPhase.TRANSFERRING,
                errorMessage = null,
                isVpnLockdownSuspected = false,
                progress = TransferProgress(
                    fileName = fileName,
                    bytesTransferred = 0L,
                    totalBytes = totalBytes,
                    speedMBps = 0.0,
                    activeStreams = activeStreams,
                ),
            )
        }
    }

    fun onTransferProgress(
        fileName: String,
        bytesTransferred: Long,
        totalBytes: Long,
        speedMBps: Double,
        activeStreams: Int,
    ) {
        _uiState.update {
            it.copy(
                phase = TransferPhase.TRANSFERRING,
                progress = TransferProgress(
                    fileName = fileName,
                    bytesTransferred = bytesTransferred,
                    totalBytes = totalBytes,
                    speedMBps = speedMBps,
                    activeStreams = activeStreams,
                ),
            )
        }
    }

    fun onTransferCompleted(fileName: String, totalBytes: Long, finalSpeedMBps: Double, activeStreams: Int) {
        _uiState.update {
            it.copy(
                phase = TransferPhase.COMPLETED,
                isVpnLockdownSuspected = false,
                progress = TransferProgress(
                    fileName = fileName,
                    bytesTransferred = totalBytes,
                    totalBytes = totalBytes,
                    speedMBps = finalSpeedMBps,
                    activeStreams = activeStreams,
                ),
            )
        }
    }

    fun onTransferError(message: String) {
        _uiState.update {
            it.copy(
                phase = TransferPhase.ERROR,
                errorMessage = message,
            )
        }
    }

    fun reset() {
        _uiState.update {
            it.copy(
                phase = TransferPhase.IDLE,
                progress = null,
                errorMessage = null,
            )
        }
    }
}
