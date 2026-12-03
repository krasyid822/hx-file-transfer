package com.lanxfer.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import java.io.IOException
import java.net.Socket

class WifiNetworkBinder(context: Context) {
    private val connectivityManager =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    @Suppress("DEPRECATION")
    fun findWifiNetwork(): Network? {
        val active = connectivityManager.activeNetwork
        if (active != null) {
            val activeCaps = connectivityManager.getNetworkCapabilities(active)
            if (activeCaps != null && activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                return active
            }
        }
        return connectivityManager.allNetworks.firstOrNull { network ->
            val caps = connectivityManager.getNetworkCapabilities(network)
            caps != null &&
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
        }
    }

    /**
     * Binds the given socket to the active Wi-Fi network before connect() is called,
     * preventing Android from routing LAN traffic over cellular when Wi-Fi has no internet.
     * Falls back to default routing if the OS denies socket binding with EPERM.
     */
    fun bindSocketToWifi(socket: Socket): Boolean {
        val wifiNetwork = findWifiNetwork() ?: return false
        return try {
            wifiNetwork.bindSocket(socket)
            true
        } catch (_: IOException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }
}
