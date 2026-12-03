package com.lanxfer.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.nsd.NsdManager
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.provider.Settings
import android.os.SystemClock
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
import com.lanxfer.network.PairingManager
import com.lanxfer.network.SingleStreamTransferClient
import com.lanxfer.network.SingleStreamTransferServer
import com.lanxfer.network.TlsSecurityManager
import com.lanxfer.network.WifiNetworkBinder
import com.lanxfer.service.TransferForegroundService
import com.lanxfer.storage.StagingStorageManager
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
    private lateinit var wifiDiagnostics: WifiDiagnostics

    private var discoveryJob: Job? = null
    private var serverJob: Job? = null
    private var activeServer: SingleStreamTransferServer? = null
    private var registrationListener: NsdManager.RegistrationListener? = null
    private var pendingSendMultiple: Boolean? = null

    private val permissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
            viewModel.updateWifiDiagnostics(wifiDiagnostics.checkCurrentWifiBand())
            viewModel.updateVpnStatus(wifiDiagnostics.isVpnActive())
        }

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
        wifiDiagnostics = WifiDiagnostics(this)

        viewModel.updateWifiDiagnostics(wifiDiagnostics.checkCurrentWifiBand())
        viewModel.updateVpnStatus(wifiDiagnostics.isVpnActive())
        requestRequiredPermissions()

        setContent {
            MaterialTheme {
                val uiState by viewModel.uiState.collectAsStateWithLifecycle()
                LanXferScreen(
                    uiState = uiState,
                    onSelectPeer = viewModel::selectPeer,
                    onToggleDiscovery = ::toggleDiscovery,
                    onToggleReceive = ::toggleReceiveServer,
                    onSendFileClick = { launchSendPicker(multiple = false) },
                    onSendMultipleClick = { launchSendPicker(multiple = true) },
                    onConfirmPairing = {
                        viewModel.confirmPairing()
                        val multiple = pendingSendMultiple
                        pendingSendMultiple = null
                        if (multiple != null) {
                            launchPicker(multiple)
                        }
                    },
                    onDismissPairing = {
                        pendingSendMultiple = null
                        viewModel.dismissPairing()
                    },
                    onOpenVpnSettings = {
                        startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                    },
                )
            }
        }
    }

    private fun requestRequiredPermissions() {
        val needed = buildList {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                add(Manifest.permission.POST_NOTIFICATIONS)
                add(Manifest.permission.NEARBY_WIFI_DEVICES)
            }
            add(Manifest.permission.ACCESS_COARSE_LOCATION)
            add(Manifest.permission.ACCESS_FINE_LOCATION)
        }.filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }
        if (needed.isNotEmpty()) {
            permissionLauncher.launch(needed.toTypedArray())
        }
    }

    private fun launchSendPicker(multiple: Boolean) {
        val peer = viewModel.uiState.value.selectedPeer ?: run {
            viewModel.onTransferError("Select a peer first")
            return
        }
        val fp = peer.txt.fingerprint
        if (fp.isNotBlank() && !viewModel.isPeerPaired(fp)) {
            pendingSendMultiple = multiple
            val pin = PairingManager.derivePairingPin(fp)
            viewModel.requestPairingConfirmation(peer, pin)
            return
        }
        launchPicker(multiple)
    }

    private fun launchPicker(multiple: Boolean) {
        if (multiple) {
            multipleFilesPicker.launch(arrayOf("*/*"))
        } else {
            singleFilePicker.launch(arrayOf("*/*"))
        }
    }

    override fun onResume() {
        super.onResume()
        viewModel.updateWifiDiagnostics(wifiDiagnostics.checkCurrentWifiBand())
        viewModel.updateVpnStatus(wifiDiagnostics.isVpnActive())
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
        val stagingDir = File(cacheDir, "staging").apply { mkdirs() }
        val serverIdentity = TlsSecurityManager.createOrLoadAndroidServerIdentity()

        var receiveStartMs = 0L
        var lastUiUpdateMs = 0L

        val server = SingleStreamTransferServer(
            outputDir = receiveDir,
            port = 0,
            stagingDir = stagingDir,
            sslContext = serverIdentity.sslContext,
            onTransferStarted = { fileName, totalBytes, activeStreams ->
                receiveStartMs = SystemClock.elapsedRealtime()
                lastUiUpdateMs = 0L
                runOnUiThread {
                    viewModel.onTransferStarted(fileName, totalBytes, activeStreams)
                }
            },
            onProgress = { fileName, bytesTransferred, totalBytes, activeStreams ->
                val now = SystemClock.elapsedRealtime()
                if (now - lastUiUpdateMs >= 150L || bytesTransferred >= totalBytes) {
                    lastUiUpdateMs = now
                    val elapsedMs = (now - receiveStartMs).coerceAtLeast(1L)
                    val speedMBps = TransferSpeedMeter.calculateMBps(bytesTransferred, elapsedMs)
                    val percent = if (totalBytes > 0L) ((bytesTransferred * 100L) / totalBytes).toInt() else 0
                    runOnUiThread {
                        viewModel.onTransferProgress(
                            fileName = fileName,
                            bytesTransferred = bytesTransferred,
                            totalBytes = totalBytes,
                            speedMBps = speedMBps,
                            activeStreams = activeStreams,
                        )
                        startService(
                            TransferForegroundService.updateProgressIntent(
                                this@MainActivity,
                                fileName,
                                percent,
                                speedMBps,
                            ),
                        )
                    }
                }
            },
            onFileReceived = { file, relativePath ->
                val displayName = File(relativePath).name.ifBlank { file.name }
                StagingStorageManager.publishStagedFileToMediaStore(
                    context = this@MainActivity,
                    stagingFile = file,
                    displayName = displayName,
                )
            },
            onTransferCompleted = { fileName, totalBytes, activeStreams ->
                val elapsedMs = (SystemClock.elapsedRealtime() - receiveStartMs).coerceAtLeast(1L)
                val speedMBps = TransferSpeedMeter.calculateMBps(totalBytes, elapsedMs)
                runOnUiThread {
                    viewModel.onTransferCompleted(fileName, totalBytes, speedMBps, activeStreams)
                }
            },
            onError = { msg ->
                runOnUiThread {
                    viewModel.onTransferError(msg)
                }
            },
        )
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
                    fingerprint = serverIdentity.fingerprintHex,
                )
                viewModel.setPairingPin(PairingManager.derivePairingPin(serverIdentity.fingerprintHex))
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
        viewModel.setPairingPin(null)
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
                val startTimeMs = SystemClock.elapsedRealtime()
                var lastUiUpdateMs = 0L

                val progressCallback: (Long, Long) -> Unit = { bytesTransferred, total ->
                    val now = SystemClock.elapsedRealtime()
                    if (now - lastUiUpdateMs >= 150L || bytesTransferred >= total) {
                        lastUiUpdateMs = now
                        val elapsedMs = (now - startTimeMs).coerceAtLeast(1L)
                        val speedMBps = TransferSpeedMeter.calculateMBps(bytesTransferred, elapsedMs)
                        val percent = if (total > 0L) ((bytesTransferred * 100L) / total).toInt() else 0
                        runOnUiThread {
                            viewModel.onTransferProgress(
                                fileName = displayName,
                                bytesTransferred = bytesTransferred,
                                totalBytes = total,
                                speedMBps = speedMBps,
                                activeStreams = activeStreams,
                            )
                            startService(
                                TransferForegroundService.updateProgressIntent(
                                    this@MainActivity,
                                    displayName,
                                    percent,
                                    speedMBps,
                                ),
                            )
                        }
                    }
                }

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
                            sslContext = sslContext,
                            onProgress = progressCallback,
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
                            sslContext = sslContext,
                            onProgress = progressCallback,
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
                            onProgress = progressCallback,
                        )
                    }
                }

                val elapsedMs = (SystemClock.elapsedRealtime() - startTimeMs).coerceAtLeast(1L)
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
                val rawMsg = e.message ?: "Transfer failed"
                val isPermissionBlocked =
                    rawMsg.contains("eacces", ignoreCase = true) ||
                        rawMsg.contains("eperm", ignoreCase = true)
                val msg = if (isPermissionBlocked) {
                    viewModel.setVpnLockdownSuspected(true)
                    "$rawMsg\n(Kemungkinan 'Block connections without VPN' aktif di Pengaturan VPN Android — matikan opsi tersebut agar LAN tidak diblokir)"
                } else {
                    rawMsg
                }
                viewModel.onTransferError(msg)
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
