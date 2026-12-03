package com.lanxfer.network

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.net.InetAddress

class SingleStreamTransferEngineTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun loopbackMultiChunkTransfer1_5MB() = runBlocking {
        val srcDir = tempFolder.newFolder("src")
        val dstDir = tempFolder.newFolder("dst")
        val srcFile = File(srcDir, "sample_1_5mb.bin")

        val payload = ByteArray(1_572_864) { i -> ((i * 31 + 7) % 256).toByte() }
        srcFile.writeBytes(payload)

        val server = SingleStreamTransferServer(dstDir, port = 0)
        val serverJob = launch(Dispatchers.IO) {
            server.run(this)
        }

        try {
            val result = SingleStreamTransferClient.sendSingleFile(
                address = InetAddress.getLoopbackAddress(),
                port = server.localPort,
                file = srcFile,
                deviceId = "android-test-1",
                deviceName = "Android-Test",
                wifiNetworkBinder = null,
            )

            assertTrue(result.verified)
            assertEquals(payload.size.toLong(), result.bytesTransferred)

            val received = File(dstDir, "sample_1_5mb.bin").readBytes()
            assertArrayEquals(payload, received)
        } finally {
            server.close()
            serverJob.cancel()
        }
    }

    @Test
    fun loopbackZeroByteFileTransfer() = runBlocking {
        val srcDir = tempFolder.newFolder("src_empty")
        val dstDir = tempFolder.newFolder("dst_empty")
        val srcFile = File(srcDir, "empty.bin")
        srcFile.writeBytes(ByteArray(0))

        val server = SingleStreamTransferServer(dstDir, port = 0)
        val serverJob = launch(Dispatchers.IO) {
            server.run(this)
        }

        try {
            val result = SingleStreamTransferClient.sendSingleFile(
                address = InetAddress.getLoopbackAddress(),
                port = server.localPort,
                file = srcFile,
                deviceId = "android-test-1",
                deviceName = "Android-Test",
                wifiNetworkBinder = null,
            )

            assertTrue(result.verified)
            assertEquals(0L, result.bytesTransferred)

            val received = File(dstDir, "empty.bin").readBytes()
            assertEquals(0, received.size)
        } finally {
            server.close()
            serverJob.cancel()
        }
    }

    @Test
    fun corruptedSegmentDigestThrowsSegmentHashMismatch() = runBlocking {
        val dstDir = tempFolder.newFolder("dst_corrupt")
        val destFile = File(dstDir, "corrupt.bin")
        destFile.writeBytes(ByteArray(4))

        val serverSocket = TunedSocketFactory.createBoundServerSocket(0)
        val port = serverSocket.localPort

        val clientJob = launch(Dispatchers.IO) {
            TunedSocketFactory.createAndConnectClientSocket(
                address = InetAddress.getLoopbackAddress(),
                port = port,
            ).use { socket ->
                val out = socket.getOutputStream()
                val chunk = DataChunkPayload(
                    fileId = 0,
                    byteOffset = 0L,
                    data = byteArrayOf(1, 2, 3, 4),
                )
                out.write(chunk.encodeFrame())

                val badComplete = SegmentCompletePayload(
                    fileId = 0,
                    workerIndex = 0,
                    sha256 = ByteArray(32) { 0xFF.toByte() },
                )
                out.write(badComplete.encodeFrame())
                out.flush()
            }
        }

        try {
            TunedSocketFactory.acceptTunedSocket(serverSocket).use { accepted ->
                try {
                    SingleStreamTransferServer.receiveSegmentToFile(
                        workerIn = java.io.DataInputStream(java.io.BufferedInputStream(accepted.getInputStream())),
                        destFile = destFile,
                        expectedFileId = 0,
                        expectedWorkerIndex = 0,
                        expectedBytes = 4L,
                    )
                    fail("Expected TransferException with SEGMENT_HASH_MISMATCH")
                } catch (e: TransferException) {
                    assertEquals("SEGMENT_HASH_MISMATCH", e.code)
                }
            }
        } finally {
            serverSocket.close()
            clientJob.join()
        }
    }

    @Test
    fun `loopback parallel 4 streams 17 MB file with staging`() = runBlocking {
        val srcDir = tempFolder.newFolder("src_p4")
        val dstDir = tempFolder.newFolder("dst_p4")
        val stagingDir = tempFolder.newFolder("stage_p4")
        val srcFile = File(srcDir, "large_17mb.bin")

        val size = 17 * 1024 * 1024 + 123
        val data = ByteArray(size) { i -> ((i * 17 + 3) % 256).toByte() }
        srcFile.writeBytes(data)

        val server = SingleStreamTransferServer(dstDir, port = 0, stagingDir = stagingDir)
        val serverJob = launch { server.run(this) }
        try {
            val result = SingleStreamTransferClient.sendFileParallel(
                address = InetAddress.getLoopbackAddress(),
                port = server.localPort,
                file = srcFile,
                deviceId = "dev-android-1",
                deviceName = "Android-Test",
                maxStreams = 4,
            )

            assertTrue(result.verified)
            assertEquals(data.size.toLong(), result.bytesTransferred)

            val received = File(dstDir, "large_17mb.bin").readBytes()
            assertArrayEquals(data, received)
            assertTrue(
                "Staging directory should be cleaned up",
                stagingDir.listFiles()?.isEmpty() ?: true,
            )
        } finally {
            server.close()
            serverJob.cancel()
        }
    }

    @Test
    fun `loopback tar_stream transfers 12 small files`() = runBlocking {
        val srcDir = tempFolder.newFolder("src_tar")
        val dstDir = tempFolder.newFolder("dst_tar")
        File(srcDir, "nested").mkdirs()

        val files = (0 until 12).map { i ->
            val rel = if (i % 2 == 0) "file_$i.txt" else "nested/file_$i.txt"
            val f = File(srcDir, rel)
            f.writeText("content-$i-${"x".repeat(i * 100)}")
            f
        }

        val server = SingleStreamTransferServer(dstDir, port = 0)
        val serverJob = launch { server.run(this) }
        try {
            val result = SingleStreamTransferClient.sendTarStream(
                address = InetAddress.getLoopbackAddress(),
                port = server.localPort,
                baseDir = srcDir,
                files = files,
                deviceId = "dev-android-1",
                deviceName = "Android-Test",
            )

            assertTrue(result.verified)
            for (i in 0 until 12) {
                val rel = if (i % 2 == 0) "file_$i.txt" else "nested/file_$i.txt"
                val actual = File(dstDir, rel).readText()
                assertEquals("content-$i-${"x".repeat(i * 100)}", actual)
            }
        } finally {
            server.close()
            serverJob.cancel()
        }
    }
}
