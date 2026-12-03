package com.lanxfer.discovery

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

const val MDNS_SERVICE_TYPE = "_lanxfer._tcp."
const val PROTOCOL_VERSION = "1"
const val MAX_DEVICE_NAME_BYTES = 64
const val FIVE_GHZ_THRESHOLD_MHZ = 5000

data class ParsedTxt(
    val version: String,
    val deviceName: String,
    val os: String,
    val fingerprint: String,
)

data class PeerInfo(
    val serviceName: String,
    val hostAddress: InetAddress,
    val port: Int,
    val txt: ParsedTxt,
)

sealed class DiscoveryEvent {
    data class PeerFound(val peer: PeerInfo) : DiscoveryEvent()
    data class PeerLost(val serviceName: String) : DiscoveryEvent()
    data class Error(val message: String, val cause: Throwable? = null) : DiscoveryEvent()
}

data class WifiBandDiagnostics(
    val frequencyMhz: Int?,
    val is5Ghz: Boolean,
    val warning: String?,
)

/**
 * Prioritizes non-loopback IPv4, then any IPv4, then non-loopback IPv6, then any IPv6.
 */
fun selectPreferredAddress(addresses: List<InetAddress>): InetAddress? {
    return addresses.firstOrNull { it is Inet4Address && !it.isLoopbackAddress }
        ?: addresses.firstOrNull { it is Inet4Address }
        ?: addresses.firstOrNull { it is Inet6Address && !it.isLoopbackAddress }
        ?: addresses.firstOrNull { it is Inet6Address }
}

/**
 * Builds mandatory TXT records for `_lanxfer._tcp.` advertisement.
 */
fun buildTxtRecords(
    deviceName: String,
    os: String = "android",
    fingerprint: String,
): Map<String, ByteArray> {
    val nameBytes = deviceName.toByteArray(Charsets.UTF_8)
    require(nameBytes.isNotEmpty() && nameBytes.size <= MAX_DEVICE_NAME_BYTES) {
        "deviceName must be 1..$MAX_DEVICE_NAME_BYTES UTF-8 bytes, got ${nameBytes.size}"
    }
    require(os.isNotEmpty()) { "os cannot be empty" }
    require(fingerprint.isNotEmpty()) { "fingerprint cannot be empty" }

    return mapOf(
        "v" to PROTOCOL_VERSION.toByteArray(Charsets.UTF_8),
        "name" to nameBytes,
        "os" to os.toByteArray(Charsets.UTF_8),
        "fp" to fingerprint.toByteArray(Charsets.UTF_8),
    )
}

/**
 * Parses and validates mandatory TXT records from a resolved NsdServiceInfo.
 */
fun parseTxtRecords(attributes: Map<String, ByteArray?>): ParsedTxt? {
    val version = attributes["v"]?.toString(Charsets.UTF_8) ?: return null
    if (version != PROTOCOL_VERSION) return null

    val deviceName = attributes["name"]?.toString(Charsets.UTF_8)?.takeIf { it.isNotEmpty() } ?: return null
    val os = attributes["os"]?.toString(Charsets.UTF_8)?.takeIf { it.isNotEmpty() } ?: return null
    val fingerprint = attributes["fp"]?.toString(Charsets.UTF_8)?.takeIf { it.isNotEmpty() } ?: return null

    return ParsedTxt(
        version = version,
        deviceName = deviceName,
        os = os,
        fingerprint = fingerprint,
    )
}

/**
 * Evaluates Wi-Fi frequency in MHz and emits a warning if operating on 2.4 GHz (< 5000 MHz).
 */
fun evaluateWifiFrequency(frequencyMhz: Int?): WifiBandDiagnostics {
    return when {
        frequencyMhz == null || frequencyMhz <= 0 -> WifiBandDiagnostics(
            frequencyMhz = frequencyMhz,
            is5Ghz = false,
            warning = "Wi-Fi frequency unavailable; unable to confirm 5 GHz band.",
        )
        frequencyMhz < FIVE_GHZ_THRESHOLD_MHZ -> WifiBandDiagnostics(
            frequencyMhz = frequencyMhz,
            is5Ghz = false,
            warning = "Connected to 2.4 GHz Wi-Fi ($frequencyMhz MHz). Switch to 5 GHz for maximum transfer speed.",
        )
        else -> WifiBandDiagnostics(
            frequencyMhz = frequencyMhz,
            is5Ghz = true,
            warning = null,
        )
    }
}
