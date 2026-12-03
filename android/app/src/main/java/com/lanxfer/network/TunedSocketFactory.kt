package com.lanxfer.network

import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

object TunedSocketFactory {
    const val SOCKET_BUFFER_SIZE: Int = 2 * 1024 * 1024 // 2 MB

    /**
     * Creates an unbound [Socket], tunes `SO_REUSEADDR`, `SO_RCVBUF`, and `SO_SNDBUF`
     * to 2 MB, optionally binds it to the active Wi-Fi [android.net.Network] BEFORE
     * calling `connect()`, and enables `TCP_NODELAY` after connecting.
     */
    fun createAndConnectClientSocket(
        address: InetAddress,
        port: Int,
        wifiNetworkBinder: WifiNetworkBinder? = null,
        connectTimeoutMs: Int = 10_000,
    ): Socket {
        val socket = Socket()
        socket.reuseAddress = true
        socket.receiveBufferSize = SOCKET_BUFFER_SIZE
        socket.sendBufferSize = SOCKET_BUFFER_SIZE
        wifiNetworkBinder?.bindSocketToWifi(socket)
        socket.connect(InetSocketAddress(address, port), connectTimeoutMs)
        socket.tcpNoDelay = true
        socket.keepAlive = true
        return socket
    }

    /**
     * Creates an unbound [ServerSocket], tunes `SO_REUSEADDR` and `SO_RCVBUF` to 2 MB
     * BEFORE calling `bind()`.
     */
    fun createBoundServerSocket(port: Int = 0, backlog: Int = 128): ServerSocket {
        val serverSocket = ServerSocket()
        serverSocket.reuseAddress = true
        serverSocket.receiveBufferSize = SOCKET_BUFFER_SIZE
        serverSocket.bind(InetSocketAddress(port), backlog)
        return serverSocket
    }

    /**
     * Creates an unbound [SSLServerSocket], tunes `SO_REUSEADDR` and `SO_RCVBUF` to 2 MB,
     * configures TLS 1.3 + preferred cipher suites BEFORE calling `bind()`.
     */
    fun createBoundTlsServerSocket(
        port: Int = 0,
        sslContext: SSLContext,
        backlog: Int = 128,
    ): SSLServerSocket {
        val serverSocket = sslContext.serverSocketFactory.createServerSocket() as SSLServerSocket
        serverSocket.reuseAddress = true
        serverSocket.receiveBufferSize = SOCKET_BUFFER_SIZE
        serverSocket.enabledProtocols = arrayOf(TlsSecurityManager.PREFERRED_TLS_PROTOCOL)
        serverSocket.bind(InetSocketAddress(port), backlog)
        return serverSocket
    }

    /**
     * Accepts a connection from [serverSocket] and enables `TCP_NODELAY`.
     */
    fun acceptTunedSocket(serverSocket: ServerSocket): Socket {
        val socket = serverSocket.accept()
        socket.tcpNoDelay = true
        socket.keepAlive = true
        return socket
    }

    /**
     * Creates a pre-tuned, Wi-Fi-bound client socket and upgrades it to TLS 1.3.
     */
    fun createAndConnectTlsClientSocket(
        address: InetAddress,
        port: Int,
        sslContext: SSLContext,
        wifiNetworkBinder: WifiNetworkBinder? = null,
        connectTimeoutMs: Int = 10_000,
    ): SSLSocket {
        val plain = createAndConnectClientSocket(address, port, wifiNetworkBinder, connectTimeoutMs)
        return TlsSecurityManager.wrapClientSocket(
            sslContext = sslContext,
            plainSocket = plain,
            host = address.hostAddress ?: "localhost",
            port = port,
        )
    }
}
