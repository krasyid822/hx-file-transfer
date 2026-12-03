package com.lanxfer.discovery

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build

class WifiDiagnostics(context: Context) {
    private val appContext = context.applicationContext
    private val connectivityManager =
        appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val wifiManager =
        appContext.getSystemService(Context.WIFI_SERVICE) as WifiManager

    fun checkCurrentWifiBand(): WifiBandDiagnostics {
        val frequency = readCurrentWifiFrequencyMhz()
        return evaluateWifiFrequency(frequency)
    }

    @Suppress("DEPRECATION")
    fun isVpnActive(): Boolean {
        val activeCaps = connectivityManager.activeNetwork?.let {
            connectivityManager.getNetworkCapabilities(it)
        }
        if (activeCaps != null && activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
            return true
        }
        return connectivityManager.allNetworks.any { network ->
            val caps = connectivityManager.getNetworkCapabilities(network)
            caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        }
    }

    private fun readCurrentWifiFrequencyMhz(): Int? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val activeNetwork = connectivityManager.activeNetwork
            val caps = activeNetwork?.let { connectivityManager.getNetworkCapabilities(it) }
            val transportInfo = caps?.transportInfo
            if (transportInfo is WifiInfo && transportInfo.frequency > 0) {
                return transportInfo.frequency
            }
        }
        return readLegacyWifiFrequencyMhz()
    }

    @Suppress("DEPRECATION")
    private fun readLegacyWifiFrequencyMhz(): Int? {
        val info = wifiManager.connectionInfo ?: return null
        return info.frequency.takeIf { it > 0 }
    }
}
