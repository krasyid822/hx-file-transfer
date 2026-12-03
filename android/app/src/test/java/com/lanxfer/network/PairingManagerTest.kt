package com.lanxfer.network

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingManagerTest {

    @Test
    fun derivePairingPinMatchesCrossPlatformVector() {
        // 0x0001E240 = 123456
        val fp = "0001e240" + "0".repeat(56)
        assertEquals("123456", PairingManager.derivePairingPin(fp))
        assertTrue(PairingManager.verifyPairingPin(fp, "123456"))
        assertFalse(PairingManager.verifyPairingPin(fp, "123457"))
        assertFalse(PairingManager.verifyPairingPin(fp, "12345"))
    }

    @Test
    fun pairingQrRoundTrip() {
        val info = PairingInfo(
            host = "192.168.1.42",
            port = 9443,
            fingerprintHex = "ab".repeat(32),
            deviceName = "Pixel 8 Pro",
        )
        val uri = PairingManager.formatPairingQr(info)
        assertTrue(uri.startsWith("lanxfer://pair?"))
        val parsed = PairingManager.parsePairingQr(uri)
        assertEquals(info, parsed)
    }

    @Test(expected = IllegalArgumentException::class)
    fun parsePairingQrRejectsInvalidPrefix() {
        PairingManager.parsePairingQr("https://example.com")
    }
}
