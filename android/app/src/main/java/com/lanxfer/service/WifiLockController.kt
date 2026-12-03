package com.lanxfer.service

import android.content.Context
import android.net.wifi.WifiManager
import android.os.Build
import kotlinx.coroutines.CancellationException

/**
 * Manages [WifiManager.WifiLock] using [WifiManager.WIFI_MODE_FULL_LOW_LATENCY] on API 29+
 * (falling back to [WifiManager.WIFI_MODE_FULL_HIGH_PERF] on API 26-28) to keep Wi-Fi
 * throughput high during active LAN transfers.
 */
class WifiLockController(context: Context) {
    private val wifiManager =
        context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager

    private val lockMode: Int =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            WifiManager.WIFI_MODE_FULL_LOW_LATENCY
        } else {
            @Suppress("DEPRECATION")
            WifiManager.WIFI_MODE_FULL_HIGH_PERF
        }

    private val wifiLock: WifiManager.WifiLock =
        wifiManager.createWifiLock(lockMode, "lanxfer:transfer_wifi_lock").apply {
            setReferenceCounted(false)
        }

    fun acquire() {
        if (!wifiLock.isHeld) {
            wifiLock.acquire()
        }
    }

    fun release() {
        if (wifiLock.isHeld) {
            wifiLock.release()
        }
    }

    suspend inline fun <T> withWifiLock(block: () -> T): T {
        acquire()
        return try {
            block()
        } catch (ce: CancellationException) {
            throw ce
        } finally {
            release()
        }
    }
}
