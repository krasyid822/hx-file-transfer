package com.lanxfer.network

import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

data class PairingInfo(
    val host: String,
    val port: Int,
    val fingerprintHex: String,
    val deviceName: String,
)

object PairingManager {
    private const val QR_PREFIX = "lanxfer://pair?"

    /**
     * Derives a deterministic 6-digit pairing PIN from the first 4 bytes (Big-Endian u32)
     * of a 64-character lowercase SHA-256 certificate fingerprint hex string.
     */
    fun derivePairingPin(fingerprintHex: String): String {
        val bytes = decodeFingerprintHex(fingerprintHex)
        val value = ((bytes[0].toLong() and 0xFFL) shl 24) or
            ((bytes[1].toLong() and 0xFFL) shl 16) or
            ((bytes[2].toLong() and 0xFFL) shl 8) or
            (bytes[3].toLong() and 0xFFL)
        return String.format("%06d", value % 1_000_000L)
    }

    /**
     * Verifies a 6-digit pairing PIN against a certificate fingerprint.
     */
    fun verifyPairingPin(fingerprintHex: String, pin: String): Boolean {
        if (pin.length != 6 || !pin.all { it in '0'..'9' }) return false
        return try {
            derivePairingPin(fingerprintHex) == pin
        } catch (_: IllegalArgumentException) {
            false
        }
    }

    /**
     * Formats [PairingInfo] as a `lanxfer://pair?...` QR code URI.
     */
    fun formatPairingQr(info: PairingInfo): String {
        val encodedHost = URLEncoder.encode(info.host, StandardCharsets.UTF_8.name())
        val encodedName = URLEncoder.encode(info.deviceName, StandardCharsets.UTF_8.name())
        return "${QR_PREFIX}host=$encodedHost&port=${info.port}&fp=${info.fingerprintHex.lowercase()}&name=$encodedName"
    }

    /**
     * Parses a `lanxfer://pair?...` QR code URI into [PairingInfo].
     */
    fun parsePairingQr(uri: String): PairingInfo {
        require(uri.startsWith(QR_PREFIX)) { "Invalid pairing URI prefix" }
        val query = uri.removePrefix(QR_PREFIX)
        var host: String? = null
        var port: Int? = null
        var fp: String? = null
        var name: String? = null

        for (pair in query.split('&')) {
            val idx = pair.indexOf('=')
            require(idx > 0) { "Malformed query parameter" }
            val key = pair.substring(0, idx)
            val value = pair.substring(idx + 1)
            when (key) {
                "host" -> host = URLDecoder.decode(value, StandardCharsets.UTF_8.name())
                "port" -> {
                    val p = value.toIntOrNull()
                    require(p != null && p in 1..65535) { "Invalid port: $value" }
                    port = p
                }
                "fp" -> {
                    val normalized = value.lowercase()
                    decodeFingerprintHex(normalized)
                    fp = normalized
                }
                "name" -> name = URLDecoder.decode(value, StandardCharsets.UTF_8.name())
            }
        }

        return PairingInfo(
            host = requireNotNull(host) { "Missing host" },
            port = requireNotNull(port) { "Missing port" },
            fingerprintHex = requireNotNull(fp) { "Missing fp" },
            deviceName = requireNotNull(name) { "Missing name" },
        )
    }

    internal fun decodeFingerprintHex(fingerprintHex: String): ByteArray {
        require(fingerprintHex.length == 64) { "Fingerprint must be 64 hex chars" }
        val out = ByteArray(32)
        for (i in 0 until 32) {
            val hi = Character.digit(fingerprintHex[i * 2], 16)
            val lo = Character.digit(fingerprintHex[i * 2 + 1], 16)
            require(hi >= 0 && lo >= 0) { "Invalid hex character in fingerprint" }
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}
