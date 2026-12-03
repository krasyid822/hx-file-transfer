package com.lanxfer.ui

import com.lanxfer.discovery.ParsedTxt
import com.lanxfer.discovery.PeerInfo
import com.lanxfer.discovery.WifiBandDiagnostics
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.net.InetAddress

class TransferUiStateTest {
    @Test
    fun `speed meter calculates MBps accurately`() {
        // 50 MiB in 1000 ms => 50.0 MB/s
        val fiftyMiB = 50L * 1024L * 1024L
        val mbps = TransferSpeedMeter.calculateMBps(bytesDelta = fiftyMiB, elapsedMillis = 1000L)
        assertEquals(50.0, mbps, 0.001)
    }

    @Test
    fun `speed meter handles zero or negative inputs`() {
        assertEquals(0.0, TransferSpeedMeter.calculateMBps(0L, 1000L), 0.001)
        assertEquals(0.0, TransferSpeedMeter.calculateMBps(1024L, 0L), 0.001)
        assertEquals(0.0, TransferSpeedMeter.calculateMBps(1024L, -5L), 0.001)
    }

    @Test
    fun `transfer progress clamps fraction between 0 and 1`() {
        val zeroTotal = TransferProgress("a.bin", 100L, 0L, 0.0, 1)
        assertEquals(0f, zeroTotal.progressFraction, 0.0001f)

        val half = TransferProgress("a.bin", 500L, 1000L, 42.5, 4)
        assertEquals(0.5f, half.progressFraction, 0.0001f)
        assertEquals("42.5 MB/s", half.speedLabel)

        val overflow = TransferProgress("a.bin", 1500L, 1000L, 80.0, 4)
        assertEquals(1.0f, overflow.progressFraction, 0.0001f)
    }

    @Test
    fun `view model updates wifi band, peers, and transfer lifecycle`() {
        val vm = TransferViewModel()
        val diag = WifiBandDiagnostics(frequencyMhz = 5180, is5Ghz = true, warning = null)
        vm.updateWifiDiagnostics(diag)
        assertEquals(5180, vm.uiState.value.wifiBand.frequencyMhz)

        val peer = PeerInfo(
            serviceName = "linux-box",
            hostAddress = InetAddress.getByName("192.168.1.20"),
            port = 49152,
            txt = ParsedTxt("1", "linux-box", "linux", "a".repeat(64)),
        )
        vm.updatePeers(listOf(peer))
        vm.selectPeer(peer)
        assertEquals("linux-box", vm.uiState.value.selectedPeer?.serviceName)

        vm.onTransferStarted("video.mp4", 1000L, 4)
        assertEquals(TransferPhase.TRANSFERRING, vm.uiState.value.phase)
        assertEquals(0L, vm.uiState.value.progress?.bytesTransferred)

        vm.onTransferProgress("video.mp4", 500L, 1000L, 64.2, 4)
        assertEquals(0.5f, vm.uiState.value.progress?.progressFraction ?: 0f, 0.0001f)

        vm.onTransferCompleted("video.mp4", 1000L, 70.0, 4)
        assertEquals(TransferPhase.COMPLETED, vm.uiState.value.phase)

        vm.onTransferError("Socket closed")
        assertEquals(TransferPhase.ERROR, vm.uiState.value.phase)
        assertEquals("Socket closed", vm.uiState.value.errorMessage)

        vm.reset()
        assertEquals(TransferPhase.IDLE, vm.uiState.value.phase)
        assertNull(vm.uiState.value.progress)
        assertNull(vm.uiState.value.errorMessage)
    }
}
