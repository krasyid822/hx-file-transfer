package com.lanxfer.network

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Principal
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.net.ssl.KeyManager
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509ExtendedKeyManager
import javax.net.ssl.X509TrustManager

data class ServerTlsIdentity(
    val sslContext: SSLContext,
    val fingerprintHex: String,
)

object TlsSecurityManager {
    const val PREFERRED_TLS_PROTOCOL = "TLSv1.3"
    val PREFERRED_CIPHER_SUITES = arrayOf(
        "TLS_AES_128_GCM_SHA256",
        "TLS_CHACHA20_POLY1305_SHA256",
    )

    /**
     * Computes the lowercase 64-character SHA-256 hex fingerprint of a DER-encoded X.509 certificate.
     */
    fun computeCertFingerprintHex(certBytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(certBytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    /**
     * X.509 TrustManager that pins a peer's self-signed certificate by its SHA-256 fingerprint.
     */
    class FingerprintTrustManager(expectedFingerprintHex: String) : X509TrustManager {
        private val expectedBytes = PairingManager.decodeFingerprintHex(expectedFingerprintHex.lowercase())

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            verifyChain(chain)
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            verifyChain(chain)
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()

        private fun verifyChain(chain: Array<out X509Certificate>?) {
            if (chain.isNullOrEmpty()) {
                throw CertificateException("Empty certificate chain")
            }
            val actualDigest = MessageDigest.getInstance("SHA-256").digest(chain[0].encoded)
            if (!MessageDigest.isEqual(actualDigest, expectedBytes)) {
                throw CertificateException("Certificate SHA-256 fingerprint mismatch")
            }
        }
    }

    /**
     * Creates a client [SSLContext] configured for TLS 1.3 with fingerprint pinning.
     * Reusing this [SSLContext] across control and worker sockets enables TLS 1.3 Session Resumption.
     */
    fun createClientSslContext(expectedFingerprintHex: String): SSLContext {
        val ctx = SSLContext.getInstance(PREFERRED_TLS_PROTOCOL)
        ctx.init(null, arrayOf<TrustManager>(FingerprintTrustManager(expectedFingerprintHex)), SecureRandom())
        return ctx
    }

    @Volatile
    private var cachedServerIdentity: ServerTlsIdentity? = null

    /**
     * Creates or returns a cached software EC P-256 (`secp256r1`) self-signed X.509 v3
     * certificate in an in-memory `PKCS12` [KeyStore] and returns a TLS 1.3 server
     * [SSLContext] paired with its SHA-256 fingerprint.
     */
    fun createOrLoadAndroidServerIdentity(@Suppress("UNUSED_PARAMETER") alias: String = "lanxfer_server_tls_v2"): ServerTlsIdentity {
        cachedServerIdentity?.let { return it }
        synchronized(this) {
            cachedServerIdentity?.let { return it }
            val kpg = KeyPairGenerator.getInstance("EC")
            kpg.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
            val keyPair = kpg.generateKeyPair()

            val certDer = buildSelfSignedEcCertificateDer(keyPair)
            val cert = CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(certDer)) as X509Certificate

            val fingerprintHex = computeCertFingerprintHex(cert.encoded)
            val sslContext = SSLContext.getInstance(PREFERRED_TLS_PROTOCOL).apply {
                init(
                    arrayOf<KeyManager>(SingleCertKeyManager(keyPair.private, arrayOf(cert))),
                    null,
                    SecureRandom(),
                )
            }
            return ServerTlsIdentity(sslContext = sslContext, fingerprintHex = fingerprintHex).also {
                cachedServerIdentity = it
            }
        }
    }

    private class SingleCertKeyManager(
        private val privateKey: PrivateKey,
        private val certChain: Array<X509Certificate>,
    ) : X509ExtendedKeyManager() {
        private val alias = "lanxfer"

        private fun isEcKeyType(keyType: String?): Boolean =
            keyType != null && (keyType.equals("EC", ignoreCase = true) || keyType.startsWith("EC_", ignoreCase = true))

        override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? =
            if (isEcKeyType(keyType)) arrayOf(alias) else null

        override fun chooseClientAlias(
            keyType: Array<out String>?,
            issuers: Array<out Principal>?,
            socket: Socket?,
        ): String? = if (keyType?.any { isEcKeyType(it) } == true) alias else null

        override fun chooseEngineClientAlias(
            keyType: Array<out String>?,
            issuers: Array<out Principal>?,
            engine: SSLEngine?,
        ): String? = if (keyType?.any { isEcKeyType(it) } == true) alias else null

        override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? =
            if (isEcKeyType(keyType)) arrayOf(alias) else null

        override fun chooseServerAlias(
            keyType: String?,
            issuers: Array<out Principal>?,
            socket: Socket?,
        ): String? = if (isEcKeyType(keyType)) alias else null

        override fun chooseEngineServerAlias(
            keyType: String?,
            issuers: Array<out Principal>?,
            engine: SSLEngine?,
        ): String? = if (isEcKeyType(keyType)) alias else null

        override fun getCertificateChain(alias: String?): Array<X509Certificate>? =
            if (alias == this.alias) certChain else null

        override fun getPrivateKey(alias: String?): PrivateKey? =
            if (alias == this.alias) privateKey else null
    }

    private fun buildSelfSignedEcCertificateDer(keyPair: KeyPair): ByteArray {
        val now = System.currentTimeMillis()
        val notBefore = Date(now - 60_000L)
        val notAfter = Date(now + 10L * 365L * 24L * 60L * 60L * 1000L)
        val serial = BigInteger(64, SecureRandom()).abs().max(BigInteger.ONE)

        // OID 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
        val sigAlgId = derSeq(derOid(byteArrayOf(0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x02)))
        // CN=LANXfer (OID 2.5.4.3)
        val cnAttr = derSeq(
            derOid(byteArrayOf(0x55, 0x04, 0x03)),
            derUtf8("LANXfer"),
        )
        val name = derSeq(derSet(cnAttr))
        val validity = derSeq(derUtcTime(notBefore), derUtcTime(notAfter))
        val version = derTagged(0, derInteger(BigInteger.valueOf(2))) // v3

        val tbsCert = derSeq(
            version,
            derInteger(serial),
            sigAlgId,
            name,
            validity,
            name,
            keyPair.public.encoded,
        )

        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(keyPair.private)
        signer.update(tbsCert)
        val sigBytes = signer.sign()

        return derSeq(tbsCert, sigAlgId, derBitString(sigBytes))
    }

    private fun derTag(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        val len = content.size
        when {
            len < 128 -> out.write(len)
            len < 256 -> {
                out.write(0x81)
                out.write(len)
            }
            else -> {
                out.write(0x82)
                out.write((len ushr 8) and 0xFF)
                out.write(len and 0xFF)
            }
        }
        out.write(content)
        return out.toByteArray()
    }

    private fun derSeq(vararg items: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        for (item in items) out.write(item)
        return derTag(0x30, out.toByteArray())
    }

    private fun derSet(vararg items: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        for (item in items) out.write(item)
        return derTag(0x31, out.toByteArray())
    }

    private fun derTagged(tagNum: Int, content: ByteArray): ByteArray =
        derTag(0xA0 or tagNum, content)

    private fun derOid(encodedOid: ByteArray): ByteArray = derTag(0x06, encodedOid)

    private fun derInteger(value: BigInteger): ByteArray = derTag(0x02, value.toByteArray())

    private fun derUtf8(text: String): ByteArray =
        derTag(0x0C, text.toByteArray(StandardCharsets.UTF_8))

    private fun derBitString(bytes: ByteArray): ByteArray {
        val content = ByteArray(bytes.size + 1)
        content[0] = 0x00 // 0 unused bits
        bytes.copyInto(content, 1)
        return derTag(0x03, content)
    }

    private fun derUtcTime(date: Date): ByteArray {
        val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        return derTag(0x17, fmt.format(date).toByteArray(StandardCharsets.US_ASCII))
    }

    /**
     * Creates a server [SSLContext] configured for TLS 1.3 from [keyStore].
     */
    fun createServerSslContext(keyStore: KeyStore, keyPassword: CharArray): SSLContext {
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(keyStore, keyPassword)
        val ctx = SSLContext.getInstance(PREFERRED_TLS_PROTOCOL)
        ctx.init(kmf.keyManagers, null, SecureRandom())
        return ctx
    }

    /**
     * Wraps an already-connected pre-tuned client [plainSocket] in TLS 1.3 and completes the handshake.
     */
    fun wrapClientSocket(
        sslContext: SSLContext,
        plainSocket: Socket,
        host: String,
        port: Int,
    ): SSLSocket {
        val sslSocket = sslContext.socketFactory.createSocket(plainSocket, host, port, true) as SSLSocket
        configureTlsSocket(sslSocket, useClientMode = true)
        sslSocket.startHandshake()
        return sslSocket
    }

    /**
     * Wraps an accepted server [plainSocket] in TLS 1.3 and completes the handshake.
     */
    fun wrapServerSocket(
        sslContext: SSLContext,
        plainSocket: Socket,
    ): SSLSocket {
        val sslSocket = sslContext.socketFactory.createSocket(
            plainSocket,
            plainSocket.inetAddress.hostAddress,
            plainSocket.port,
            true,
        ) as SSLSocket
        configureTlsSocket(sslSocket, useClientMode = false)
        sslSocket.startHandshake()
        return sslSocket
    }

    private fun configureTlsSocket(sslSocket: SSLSocket, useClientMode: Boolean) {
        sslSocket.useClientMode = useClientMode
        sslSocket.enabledProtocols = arrayOf(PREFERRED_TLS_PROTOCOL)
        val supported = sslSocket.supportedCipherSuites.toSet()
        val preferred = PREFERRED_CIPHER_SUITES.filter { it in supported }.toTypedArray()
        if (preferred.isNotEmpty()) {
            sslSocket.enabledCipherSuites = preferred
        }
    }
}
