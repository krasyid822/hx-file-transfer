package com.lanxfer.network

import java.net.Socket
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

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
