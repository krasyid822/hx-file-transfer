package com.lanxfer.network

import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.InetAddress
import java.nio.file.Files

class TlsSecurityManagerTest {
    @Test
    fun softwareServerIdentityCompletesTls13LoopbackTransfer() = runBlocking {
        val identity = TlsSecurityManager.createOrLoadAndroidServerIdentity()
        assertEquals(64, identity.fingerprintHex.length)

        val tempDir = Files.createTempDirectory("lanxfer_tls_test").toFile()
        val outDir = File(tempDir, "out").apply { mkdirs() }
        val srcFile = File(tempDir, "hello.bin")
        val payload = ByteArray(1024 * 64) { (it % 251).toByte() }
        srcFile.writeBytes(payload)

        val server = SingleStreamTransferServer(
            outputDir = outDir,
            port = 0,
            sslContext = identity.sslContext,
        )
        val serverJob = launch {
            server.run(this)
        }
        try {
            val clientSsl = TlsSecurityManager.createClientSslContext(identity.fingerprintHex)
            val result = SingleStreamTransferClient.sendSingleFile(
                address = InetAddress.getLoopbackAddress(),
                port = server.localPort,
                file = srcFile,
                deviceId = "test-client",
                deviceName = "TestClient",
                sslContext = clientSsl,
            )
            assertTrue(result.verified)
            assertEquals(payload.size.toLong(), result.bytesTransferred)
            assertArrayEquals(payload, File(outDir, "hello.bin").readBytes())
        } finally {
            server.close()
            serverJob.cancel()
            tempDir.deleteRecursively()
        }
    }
}
