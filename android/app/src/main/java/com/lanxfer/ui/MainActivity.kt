package com.lanxfer.ui

import android.net.Uri
import android.net.nsd.NsdManager
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.getValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import com.lanxfer.discovery.DiscoveryEvent
import com.lanxfer.discovery.NsdDiscoveryManager
import com.lanxfer.discovery.PeerInfo
import com.lanxfer.discovery.WifiDiagnostics
import com.lanxfer.network.SingleStreamTransferClient
import com.lanxfer.network.SingleStreamTransferServer
import com.lanxfer.network.TlsSecurityManager
import com.lanxfer.network.WifiNetworkBinder
import com.lanxfer.service.TransferForegroundService
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.UUID

class MainActivity : ComponentActivity() {
    private val viewModel: TransferViewModel by viewModels()

    private lateinit var nsdDiscoveryManager: NsdDiscoveryManager
    private lateinit var wifiNetworkBinder: WifiNetworkBinder

    private var discoveryJob: Job? = null
    private var serverJob: Job? = null
    private var activeServer: SingleStreamTransferServer? = null
    private var registrationListener: NsdManager.RegistrationListener? = null

    private val singleFilePicker =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
            if (uri != null) {
                startSendUris(listOf(uri))
            }
        }

    private val multipleFilesPicker =
        registerForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris: List<Uri> ->
            if (uris.isNotEmpty()) {
                startSendUris(uris)
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        nsdDiscoveryManager = NsdDiscoveryManager(this)
        wifiNetworkBinder = WifiNetworkBinder(this)

        val wifiDiagnostics = WifiDiagnostics(this)
        viewModel.updateWifiDiagnostics(wifiDiagnostics.checkCurrentWifiBand())

        setContent {
            MaterialTheme {
                val uiState by viewModel.uiState.collectAsStateWithLifecycle()
                LanXferScreen(
                    uiState = uiState,
                    onSelectPeer = viewModel::selectPeer,
                    onToggleDiscovery = ::toggleDiscovery,
                    onToggleReceive = ::toggleReceiveServer,
                    onSendFileClick = { singleFilePicker.launch(arrayOf("*/*")) },
                    onSendMultipleClick = { multipleFilesPicker.launch(arrayOf("*/*")) },
                )
            }
        }
    }

    override fun onDestroy() {
        stopDiscovery()
        stopReceiveServer()
        super.onDestroy()
    }

    private fun toggleDiscovery() {
        if (discoveryJob?.isActive == true) {
            stopDiscovery()
            return
        }
        viewModel.setDiscovering(true)
        val discoveredPeers = LinkedHashMap<String, PeerInfo>()
        discoveryJob = lifecycleScope.launch {
            try {
                nsdDiscoveryManager.discoverPeers().collect { event ->
                    when (event) {
                        is DiscoveryEvent.PeerFound -> {
                            discoveredPeers[event.peer.serviceName] = event.peer
                            viewModel.updatePeers(discoveredPeers.values.toList())
                        }
                        is DiscoveryEvent.PeerLost -> {
                            discoveredPeers.remove(event.serviceName)
                            viewModel.updatePeers(discoveredPeers.values.toList())
                        }
                        is DiscoveryEvent.Error -> {
                            viewModel.onTransferError(event.message)
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                viewModel.onTransferError(e.message ?: "Discovery failed")
            }
        }
    }

    private fun stopDiscovery() {
        discoveryJob?.cancel()
        discoveryJob = null
        if (viewModel.uiState.value.phase == TransferPhase.DISCOVERING) {
            viewModel.setDiscovering(false)
        }
    }

    private fun toggleReceiveServer() {
        if (viewModel.uiState.value.isReceiving) {
            stopReceiveServer()
            return
        }

        val receiveDir = File(cacheDir, "received").apply { mkdirs() }
        val server = SingleStreamTransferServer(port = 0, outputDir = receiveDir)
        activeServer = server

        serverJob = lifecycleScope.launch {
            try {
                ContextCompat.startForegroundService(
                    this@MainActivity,
                    TransferForegroundService.startIntent(this@MainActivity, "LANXfer Receiver"),
                )
                val deviceName = Build.MODEL ?: "Android"
                registrationListener = nsdDiscoveryManager.advertise(
                    serviceName = "lanxfer-$deviceName",
                    port = server.localPort,
                    deviceName = deviceName,
                    fingerprint = "",
                )
                viewModel.setReceiving(true, server.localPort)
                server.run(this)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                viewModel.onTransferError(e.message ?: "Receive server error")
            } finally {
                stopReceiveServer()
            }
        }
    }

    private fun stopReceiveServer() {
        registrationListener?.let {
            nsdDiscoveryManager.unregisterService(it)
            registrationListener = null
        }
        activeServer?.close()
        activeServer = null
        serverJob?.cancel()
        serverJob = null
        viewModel.setReceiving(false, null)
        stopService(TransferForegroundService.stopIntent(this))
    }

    private fun startSendUris(uris: List<Uri>) {
        val peer = viewModel.uiState.value.selectedPeer ?: run {
            viewModel.onTransferError("Select a peer first")
            return
        }

        stopDiscovery()

        lifecycleScope.launch {
            val stagingDir = File(cacheDir, "outgoing/${UUID.randomUUID()}").apply { mkdirs() }
            try {
                val stagedFiles = withContext(Dispatchers.IO) {
                    uris.mapNotNull { uri -> stageUriToFile(uri, stagingDir) }
                }
                if (stagedFiles.isEmpty()) {
                    viewModel.onTransferError("Failed to read selected file(s)")
                    return@launch
                }

                val displayName = if (stagedFiles.size == 1) {
                    stagedFiles.first().name
                } else {
                    "${stagedFiles.size} files (TAR)"
                }
                val totalBytes = stagedFiles.sumOf { it.length() }
                val activeStreams = if (stagedFiles.size == 1 && totalBytes > PARALLEL_THRESHOLD_BYTES) 4 else 1

                viewModel.onTransferStarted(displayName, totalBytes, activeStreams)
                ContextCompat.startForegroundService(
                    this@MainActivity,
                    TransferForegroundService.startIntent(this@MainActivity, displayName),
                )

                val sslContext = peer.txt.fingerprint
                    .takeIf { it.isNotBlank() }
                    ?.let { TlsSecurityManager.createClientSslContext(it) }

                val deviceName = Build.MODEL ?: "Android"
                val startTimeMs = System.currentTimeMillis()

                val result = withContext(Dispatchers.IO) {
                    if (stagedFiles.size > 1) {
                        SingleStreamTransferClient.sendTarStream(
                            address = peer.hostAddress,
                            port = peer.port,
                            baseDir = stagingDir,
                            files = stagedFiles,
                            deviceId = deviceName,
                            deviceName = deviceName,
                            wifiNetworkBinder = wifiNetworkBinder,
                        )
                    } else if (totalBytes > PARALLEL_THRESHOLD_BYTES) {
                        SingleStreamTransferClient.sendFileParallel(
                            address = peer.hostAddress,
                            port = peer.port,
                            file = stagedFiles.first(),
                            deviceId = deviceName,
                            deviceName = deviceName,
                            maxStreams = 4,
                            wifiNetworkBinder = wifiNetworkBinder,
                        )
                    } else {
                        SingleStreamTransferClient.sendSingleFile(
                            address = peer.hostAddress,
                            port = peer.port,
                            file = stagedFiles.first(),
                            deviceId = deviceName,
                            deviceName = deviceName,
                            wifiNetworkBinder = wifiNetworkBinder,
                            sslContext = sslContext,
                        )
                    }
                }

                val elapsedMs = (System.currentTimeMillis() - startTimeMs).coerceAtLeast(1L)
                val speedMBps = TransferSpeedMeter.calculateMBps(result.bytesTransferred, elapsedMs)
                viewModel.onTransferCompleted(
                    fileName = displayName,
                    totalBytes = result.bytesTransferred,
                    finalSpeedMBps = speedMBps,
                    activeStreams = activeStreams,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                viewModel.onTransferError(e.message ?: "Transfer failed")
            } finally {
                stopService(TransferForegroundService.stopIntent(this@MainActivity))
                withContext(Dispatchers.IO) {
                    stagingDir.deleteRecursively()
                }
            }
        }
    }

    private fun stageUriToFile(uri: Uri, targetDir: File): File? {
        val name = resolveDisplayName(uri) ?: "file_${UUID.randomUUID()}"
        val destFile = File(targetDir, name)
        contentResolver.openInputStream(uri)?.use { input ->
            destFile.outputStream().use { output ->
                input.copyTo(output, bufferSize = 64 * 1024)
            }
        } ?: return null
        return destFile
    }

    private fun resolveDisplayName(uri: Uri): String? {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) {
                    return cursor.getString(idx)?.substringAfterLast('/')
                }
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/')
    }

    companion object {
        private const val PARALLEL_THRESHOLD_BYTES = 16L * 1024L * 1024L
    }
}
