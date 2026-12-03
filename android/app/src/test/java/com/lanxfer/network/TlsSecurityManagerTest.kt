package com.lanxfer.network

import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.FileInputStream
import java.net.InetAddress
import java.security.KeyStore
import javax.net.ssl.SSLHandshakeException

class TlsSecurityManagerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private fun generateTestKeyStore(password: CharArray): Pair<KeyStore, String> {
        val ksFile = File(tempFolder.root, "test-identity.p12")
        val process = ProcessBuilder(
            "keytool",
            "-genkeypair",
            "-alias", "lanxfer",
            "-keyalg", "EC",
            "-groupname", "secp256r1",
            "-sigalg", "SHA256withECDSA",
            "-validity", "1",
            "-dname", "CN=localhost",
            "-storetype", "PKCS12",
            "-keystore", ksFile.absolutePath,
            "-storepass", String(password),
            "-keypass", String(password),
        ).redirectErrorStream(true).start()
        val exitCode = process.waitFor()
        check(exitCode == 0) { "keytool failed with exit code $exitCode" }

        val ks = KeyStore.getInstance("PKCS12")
        FileInputStream(ksFile).use { ks.load(it, password) }
        val cert = ks.getCertificate("lanxfer")
        val fp = TlsSecurityManager.computeCertFingerprintHex(cert.encoded)
        return ks to fp
    }

    @Test
    fun tls13EndToEndTransferWithPinnedFingerprint() = runBlocking {
        val password = "changeit".toCharArray()
        val (keyStore, fingerprintHex) = generateTestKeyStore(password)
        val serverSsl = TlsSecurityManager.createServerSslContext(keyStore, password)
        val clientSsl = TlsSecurityManager.createClientSslContext(fingerprintHex)

        val outDir = tempFolder.newFolder("out")
        val srcFile = File(tempFolder.root, "tls_sample.bin")
        val payload = ByteArray(64 * 1024) { 0x3C }
        srcFile.writeBytes(payload)

        val server = SingleStreamTransferServer(
            outputDir = outDir,
            port = 0,
            sslContext = serverSsl,
        )
        val serverJob = launch { server.run(this) }

        try {
            val result = SingleStreamTransferClient.sendSingleFile(
                address = InetAddress.getLoopbackAddress(),
                port = server.localPort,
                file = srcFile,
                deviceId = "android-test",
                deviceName = "Pixel-Test",
                sslContext = clientSsl,
            )
            assertTrue(result.verified)
            assertEquals(payload.size.toLong(), result.bytesTransferred)
            assertArrayEquals(payload, File(outDir, "tls_sample.bin").readBytes())
        } finally {
            server.close()
            serverJob.cancel()
        }
    }

    @Test(expected = SSLHandshakeException::class)
    fun tls13RejectsMismatchedFingerprint() = runBlocking {
        val password = "changeit".toCharArray()
        val (keyStore, _) = generateTestKeyStore(password)
        val serverSsl = TlsSecurityManager.createServerSslContext(keyStore, password)
        val wrongClientSsl = TlsSecurityManager.createClientSslContext("ff".repeat(32))

        val outDir = tempFolder.newFolder("out_reject")
        val srcFile = File(tempFolder.root, "reject.bin")
        srcFile.writeBytes(byteArrayOf(1, 2, 3, 4))

        val server = SingleStreamTransferServer(
            outputDir = outDir,
            port = 0,
            sslContext = serverSsl,
        )
        val serverJob = launch { server.run(this) }

        try {
            SingleStreamTransferClient.sendSingleFile(
                address = InetAddress.getLoopbackAddress(),
                port = server.localPort,
                file = srcFile,
                deviceId = "android-test",
                deviceName = "Pixel-Test",
                sslContext = wrongClientSsl,
            )
            Unit
        } finally {
            server.close()
            serverJob.cancel()
        }
    }
}
