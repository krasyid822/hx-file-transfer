package com.lanxfer.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import java.net.Socket

class WifiNetworkBinder(context: Context) {
    private val connectivityManager =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    @Suppress("DEPRECATION")
    fun findWifiNetwork(): Network? {
        return connectivityManager.allNetworks.firstOrNull { network ->
            val caps = connectivityManager.getNetworkCapabilities(network)
            caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        }
    }

    /**
     * Binds the given socket to the active Wi-Fi network before connect() is called,
     * preventing Android from routing LAN traffic over cellular when Wi-Fi has no internet.
     */
    fun bindSocketToWifi(socket: Socket): Boolean {
        val wifiNetwork = findWifiNetwork() ?: return false
        wifiNetwork.bindSocket(socket)
        return true
    }
}
