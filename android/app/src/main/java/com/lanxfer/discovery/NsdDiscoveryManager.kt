package com.lanxfer.discovery

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.annotation.TargetApi
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

class NsdDiscoveryManager(context: Context) {
    private val appContext = context.applicationContext
    private val nsdManager = appContext.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val wifiManager = appContext.getSystemService(Context.WIFI_SERVICE) as WifiManager

    fun advertise(
        serviceName: String,
        port: Int,
        deviceName: String,
        fingerprint: String,
        onRegistered: (String) -> Unit = {},
        onError: (Int) -> Unit = {},
    ): NsdManager.RegistrationListener {
        val txtRecords = buildTxtRecords(deviceName = deviceName, os = "android", fingerprint = fingerprint)
        val serviceInfo = NsdServiceInfo().apply {
            this.serviceName = serviceName
            this.serviceType = MDNS_SERVICE_TYPE
            this.port = port
            txtRecords.forEach { (key, value) ->
                setAttribute(key, value.toString(Charsets.UTF_8))
            }
        }

        val listener = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(info: NsdServiceInfo) {
                onRegistered(info.serviceName)
            }

            override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                onError(errorCode)
            }

            override fun onServiceUnregistered(serviceInfo: NsdServiceInfo) = Unit

            override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                onError(errorCode)
            }
        }

        nsdManager.registerService(serviceInfo, NsdManager.PROTOCOL_DNS_SD, listener)
        return listener
    }

    fun unregisterService(listener: NsdManager.RegistrationListener) {
        try {
            nsdManager.unregisterService(listener)
        } catch (_: IllegalArgumentException) {
            // Already unregistered
        }
    }

    fun discoverPeers(): Flow<DiscoveryEvent> = callbackFlow {
        val multicastLock = wifiManager.createMulticastLock("lanxfer_mdns_lock").apply {
            setReferenceCounted(false)
            acquire()
        }

        val resolveExecutor = Executors.newSingleThreadExecutor()
        val api34Callbacks = ConcurrentHashMap<String, NsdManager.ServiceInfoCallback>()

        val discoveryListener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) = Unit

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                if (!serviceInfo.serviceType.contains("_lanxfer._tcp")) return

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    registerApi34Callback(serviceInfo, resolveExecutor, api34Callbacks) { event ->
                        trySend(event)
                    }
                } else {
                    resolveLegacy(serviceInfo) { event ->
                        trySend(event)
                    }
                }
            }

            override fun onServiceLost(serviceInfo: NsdServiceInfo) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    api34Callbacks.remove(serviceInfo.serviceName)?.let { cb ->
                        try {
                            nsdManager.unregisterServiceInfoCallback(cb)
                        } catch (_: IllegalArgumentException) {
                        }
                    }
                }
                trySend(DiscoveryEvent.PeerLost(serviceInfo.serviceName))
            }

            override fun onDiscoveryStopped(serviceType: String) = Unit

            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                trySend(DiscoveryEvent.Error("mDNS start discovery failed: $errorCode"))
                close()
            }

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
                trySend(DiscoveryEvent.Error("mDNS stop discovery failed: $errorCode"))
                close()
            }
        }

        try {
            nsdManager.discoverServices(MDNS_SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, discoveryListener)
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            trySend(DiscoveryEvent.Error("Failed to start NsdManager discovery", t))
            close(t)
        }

        awaitClose {
            try {
                nsdManager.stopServiceDiscovery(discoveryListener)
            } catch (_: IllegalArgumentException) {
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                api34Callbacks.values.forEach { cb ->
                    try {
                        nsdManager.unregisterServiceInfoCallback(cb)
                    } catch (_: IllegalArgumentException) {
                    }
                }
                api34Callbacks.clear()
            }
            resolveExecutor.shutdownNow()
            if (multicastLock.isHeld) {
                multicastLock.release()
            }
        }
    }

    @TargetApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun registerApi34Callback(
        serviceInfo: NsdServiceInfo,
        executor: java.util.concurrent.Executor,
        activeCallbacks: ConcurrentHashMap<String, NsdManager.ServiceInfoCallback>,
        emit: (DiscoveryEvent) -> Unit,
    ) {
        val callback = object : NsdManager.ServiceInfoCallback {
            override fun onServiceInfoCallbackRegistrationFailed(errorCode: Int) {
                emit(DiscoveryEvent.Error("ServiceInfoCallback registration failed: $errorCode"))
            }

            override fun onServiceUpdated(updatedInfo: NsdServiceInfo) {
                val address = selectPreferredAddress(updatedInfo.hostAddresses) ?: return
                val txt = parseTxtRecords(updatedInfo.attributes) ?: return
                emit(
                    DiscoveryEvent.PeerFound(
                        PeerInfo(
                            serviceName = updatedInfo.serviceName,
                            hostAddress = address,
                            port = updatedInfo.port,
                            txt = txt,
                        ),
                    ),
                )
            }

            override fun onServiceLost() {
                emit(DiscoveryEvent.PeerLost(serviceInfo.serviceName))
            }

            override fun onServiceInfoCallbackUnregistered() = Unit
        }
        activeCallbacks[serviceInfo.serviceName] = callback
        nsdManager.registerServiceInfoCallback(serviceInfo, executor, callback)
    }

    @Suppress("DEPRECATION")
    private fun resolveLegacy(
        serviceInfo: NsdServiceInfo,
        emit: (DiscoveryEvent) -> Unit,
    ) {
        nsdManager.resolveService(
            serviceInfo,
            object : NsdManager.ResolveListener {
                override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) {
                    emit(DiscoveryEvent.Error("Resolve failed for ${info.serviceName}: $errorCode"))
                }

                override fun onServiceResolved(resolved: NsdServiceInfo) {
                    val host = resolved.host ?: return
                    val address = selectPreferredAddress(listOf(host)) ?: return
                    val txt = parseTxtRecords(resolved.attributes) ?: return
                    emit(
                        DiscoveryEvent.PeerFound(
                            PeerInfo(
                                serviceName = resolved.serviceName,
                                hostAddress = address,
                                port = resolved.port,
                                txt = txt,
                            ),
                        ),
                    )
                }
            },
        )
    }
}
