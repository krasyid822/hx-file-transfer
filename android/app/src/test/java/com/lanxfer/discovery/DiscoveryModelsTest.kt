package com.lanxfer.discovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class DiscoveryModelsTest {

    @Test
    fun selectPreferredAddressPrioritizesNonLoopbackIpv4() {
        val ipv6Loopback = InetAddress.getByName("::1")
        val ipv6LinkLocal = InetAddress.getByName("fe80::1")
        val ipv4Loopback = InetAddress.getByName("127.0.0.1")
        val ipv4Lan = InetAddress.getByName("192.168.1.50")

        val selected = selectPreferredAddress(listOf(ipv6Loopback, ipv6LinkLocal, ipv4Loopback, ipv4Lan))
        assertEquals(ipv4Lan, selected)
    }

    @Test
    fun selectPreferredAddressFallsBackToIpv6WhenNoIpv4() {
        val ipv6Loopback = InetAddress.getByName("::1")
        val ipv6LinkLocal = InetAddress.getByName("fe80::1")

        val selected = selectPreferredAddress(listOf(ipv6Loopback, ipv6LinkLocal))
        assertEquals(ipv6LinkLocal, selected)
    }

    @Test
    fun buildAndParseTxtRecordsRoundtrip() {
        val records = buildTxtRecords(
            deviceName = "Pixel-8-Pro",
            os = "android",
            fingerprint = "0123456789abcdef",
        )
        val parsed = parseTxtRecords(records)
        assertNotNull(parsed)
        assertEquals("1", parsed?.version)
        assertEquals("Pixel-8-Pro", parsed?.deviceName)
        assertEquals("android", parsed?.os)
        assertEquals("0123456789abcdef", parsed?.fingerprint)
    }

    @Test(expected = IllegalArgumentException::class)
    fun buildTxtRecordsRejectsOversizedDeviceName() {
        val longName = "a".repeat(MAX_DEVICE_NAME_BYTES + 1)
        buildTxtRecords(deviceName = longName, os = "android", fingerprint = "abc")
    }

    @Test
    fun parseTxtRecordsRejectsInvalidVersion() {
        val records = mapOf(
            "v" to "2".toByteArray(),
            "name" to "Peer".toByteArray(),
            "os" to "linux".toByteArray(),
            "fp" to "abc".toByteArray(),
        )
        assertNull(parseTxtRecords(records))
    }

    @Test
    fun evaluateWifiFrequencyDetects24GhzAnd5Ghz() {
        val fiveGhz = evaluateWifiFrequency(5180)
        assertTrue(fiveGhz.is5Ghz)
        assertNull(fiveGhz.warning)

        val twoFourGhz = evaluateWifiFrequency(2437)
        assertFalse(twoFourGhz.is5Ghz)
        assertNotNull(twoFourGhz.warning)

        val unknown = evaluateWifiFrequency(null)
        assertFalse(unknown.is5Ghz)
        assertNotNull(unknown.warning)
    }
}
