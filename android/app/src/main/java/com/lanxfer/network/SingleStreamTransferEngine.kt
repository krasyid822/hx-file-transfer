package com.lanxfer.network

import com.lanxfer.storage.FilePreAllocator
import com.lanxfer.storage.StagingStorageManager
import com.lanxfer.storage.TarStreamCodec
import com.lanxfer.storage.TarStreamExtractor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.File
import java.io.FileInputStream
import java.io.RandomAccessFile
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

data class TransferResult(
    val transferId: String,
    val file: File,
    val bytesTransferred: Long,
    val sha256: ByteArray,
    val verified: Boolean,
)

class TransferException(
    val code: String,
    message: String,
) : Exception(message)

private data class WorkerKey(
    val sessionTokenHex: String,
    val transferIdHex: String,
    val workerIndex: Int,
)

private class ChunkItem(
    val buffer: ByteArray,
    val byteOffset: Long,
    val dataLength: Int,
)

object SingleStreamTransferClient {
    private fun connectSocket(
        address: InetAddress,
        port: Int,
        wifiNetworkBinder: WifiNetworkBinder?,
        sslContext: SSLContext?,
    ): Socket {
        return if (sslContext != null) {
            TunedSocketFactory.createAndConnectTlsClientSocket(
                address = address,
                port = port,
                sslContext = sslContext,
                wifiNetworkBinder = wifiNetworkBinder,
            )
        } else {
            TunedSocketFactory.createAndConnectClientSocket(
                address = address,
                port = port,
                wifiNetworkBinder = wifiNetworkBinder,
            )
        }
    }

    suspend fun sendSingleFile(
        address: InetAddress,
        port: Int,
        file: File,
        deviceId: String,
        deviceName: String,
        wifiNetworkBinder: WifiNetworkBinder? = null,
        sslContext: SSLContext? = null,
        onProgress: ((bytesTransferred: Long, totalBytes: Long) -> Unit)? = null,
    ): TransferResult = withContext(Dispatchers.IO) {
        require(file.exists() && file.isFile) { "File does not exist: ${file.absolutePath}" }
        val fileSize = file.length()
        val transferUuid = UUID.randomUUID()
        val transferIdStr = transferUuid.toString()

        connectSocket(
            address = address,
            port = port,
            wifiNetworkBinder = wifiNetworkBinder,
            sslContext = sslContext,
        ).use { ctrlSocket ->
            val ctrlIn = DataInputStream(BufferedInputStream(ctrlSocket.getInputStream()))
            val ctrlOut = ctrlSocket.getOutputStream()
            val ctrlBuf = ByteArray(64 * 1024)

            // 1. HELLO -> HELLO_ACK
            val hello = HelloPayload(
                deviceId = deviceId,
                deviceName = deviceName,
                maxStreams = 1,
                chunkSize = ProtocolConstants.DEFAULT_CHUNK_SIZE,
            )
            ProtocolCodec.writeFrame(ctrlOut, MessageType.HELLO, ProtocolCodec.encodeJson(hello))

            val (helloAckType, helloAckLen) = ProtocolCodec.readFrame(ctrlIn, ctrlBuf)
            if (helloAckType != MessageType.HELLO_ACK) {
                throw TransferException("UNEXPECTED_MESSAGE", "Expected HELLO_ACK, got $helloAckType")
            }
            val helloAck = ProtocolCodec.decodeJson<HelloAckPayload>(ctrlBuf, 0, helloAckLen)
            if (!helloAck.accepted) {
                throw TransferException("REJECTED", "Peer rejected HELLO")
            }
            val sessionTokenBytes = hexToBytes(helloAck.sessionToken)

            // 2. TRANSFER_OFFER -> TRANSFER_ACCEPT
            val offer = TransferOfferPayload(
                transferId = transferIdStr,
                mode = "raw",
                totalBytes = fileSize,
                files = listOf(
                    FileEntry(
                        fileId = 0L,
                        relativePath = file.name,
                        size = fileSize,
                    ),
                ),
            )
            ProtocolCodec.writeFrame(
                ctrlOut,
                MessageType.TRANSFER_OFFER,
                ProtocolCodec.encodeJson(offer),
            )

            val (acceptType, acceptLen) = ProtocolCodec.readFrame(ctrlIn, ctrlBuf)
            when (acceptType) {
                MessageType.TRANSFER_ACCEPT -> {}
                MessageType.ERROR -> {
                    val err = ProtocolCodec.decodeJson<ErrorPayload>(ctrlBuf, 0, acceptLen)
                    throw TransferException(err.code, err.message)
                }
                else -> throw TransferException("UNEXPECTED_MESSAGE", "Expected TRANSFER_ACCEPT, got $acceptType")
            }
            val accept = ProtocolCodec.decodeJson<TransferAcceptPayload>(ctrlBuf, 0, acceptLen)
            if (!accept.accepted || accept.segments.isEmpty()) {
                throw TransferException("REJECTED", "Peer rejected TRANSFER_OFFER")
            }

            // 3. Connect data worker stream & send WORKER_AUTH
            val digestBytes: ByteArray
            var totalSent = 0L

            connectSocket(
                address = address,
                port = port,
                wifiNetworkBinder = wifiNetworkBinder,
                sslContext = sslContext,
            ).use { workerSocket ->
                val workerOut = workerSocket.getOutputStream()
                val auth = WorkerAuthPayload(
                    sessionToken = sessionTokenBytes,
                    transferId = uuidToBytes(transferUuid),
                    workerIndex = 0,
                )
                ProtocolCodec.writeFrame(workerOut, MessageType.WORKER_AUTH, auth.encode())

                // 4. Zero-allocation 512 KB chunk send loop + streaming SHA-256
                val chunkSize = ProtocolConstants.DEFAULT_CHUNK_SIZE
                val frameBuf = ByteArray(
                    ProtocolConstants.HEADER_LEN + ProtocolConstants.DATA_CHUNK_HEADER_LEN + chunkSize,
                )
                val dataStart = ProtocolConstants.HEADER_LEN + ProtocolConstants.DATA_CHUNK_HEADER_LEN
                val digest = MessageDigest.getInstance("SHA-256")

                FileInputStream(file).use { fis ->
                    while (true) {
                        val read = fis.read(frameBuf, dataStart, chunkSize)
                        if (read <= 0) break

                        digest.update(frameBuf, dataStart, read)

                        val payloadLen = ProtocolConstants.DATA_CHUNK_HEADER_LEN + read
                        FrameHeader(MessageType.DATA_CHUNK, payloadLen).encodeInto(frameBuf, 0)
                        encodeDataChunkHeaderInto(
                            dest = frameBuf,
                            offset = ProtocolConstants.HEADER_LEN,
                            fileId = 0,
                            byteOffset = totalSent,
                        )

                        workerOut.write(frameBuf, 0, ProtocolConstants.HEADER_LEN + payloadLen)
                        totalSent += read
                        onProgress?.invoke(totalSent, fileSize)
                    }
                }
                workerOut.flush()

                digestBytes = digest.digest()
                val complete = SegmentCompletePayload(
                    fileId = 0,
                    workerIndex = 0,
                    sha256 = digestBytes,
                )
                ProtocolCodec.writeFrame(workerOut, MessageType.SEGMENT_COMPLETE, complete.encode())
                workerOut.flush()

                // 5. Await TRANSFER_ACK or ERROR on control stream while worker socket stays open
                val (ackType, ackLen) = ProtocolCodec.readFrame(ctrlIn, ctrlBuf)
                when (ackType) {
                    MessageType.TRANSFER_ACK -> {
                        val ack = ProtocolCodec.decodeJson<TransferAckPayload>(ctrlBuf, 0, ackLen)
                        TransferResult(
                            transferId = ack.transferId,
                            file = file,
                            bytesTransferred = totalSent,
                            sha256 = digestBytes,
                            verified = ack.verified,
                        )
                    }
                    MessageType.ERROR -> {
                        val err = ProtocolCodec.decodeJson<ErrorPayload>(ctrlBuf, 0, ackLen)
                        throw TransferException(err.code, err.message)
                    }
                    else -> throw TransferException("UNEXPECTED_MESSAGE", "Expected TRANSFER_ACK, got $ackType")
                }
            }
        }
    }

    suspend fun sendFileParallel(
        address: InetAddress,
        port: Int,
        file: File,
        deviceId: String,
        deviceName: String,
        maxStreams: Int = SingleStreamTransferServer.MAX_PARALLEL_STREAMS,
        wifiNetworkBinder: WifiNetworkBinder? = null,
        sslContext: SSLContext? = null,
        onProgress: ((bytesTransferred: Long, totalBytes: Long) -> Unit)? = null,
    ): TransferResult = withContext(Dispatchers.IO) {
        require(file.exists() && file.isFile) { "File does not exist: ${file.absolutePath}" }
        val fileSize = file.length()
        val transferUuid = UUID.randomUUID()
        val transferIdStr = transferUuid.toString()

        connectSocket(
            address = address,
            port = port,
            wifiNetworkBinder = wifiNetworkBinder,
            sslContext = sslContext,
        ).use { ctrlSocket ->
            val ctrlIn = DataInputStream(BufferedInputStream(ctrlSocket.getInputStream()))
            val ctrlOut = ctrlSocket.getOutputStream()
            val ctrlBuf = ByteArray(64 * 1024)

            val hello = HelloPayload(
                deviceId = deviceId,
                deviceName = deviceName,
                maxStreams = maxStreams.coerceIn(1, SingleStreamTransferServer.MAX_PARALLEL_STREAMS),
                chunkSize = ProtocolConstants.DEFAULT_CHUNK_SIZE,
            )
            ProtocolCodec.writeFrame(ctrlOut, MessageType.HELLO, ProtocolCodec.encodeJson(hello))

            val (helloAckType, helloAckLen) = ProtocolCodec.readFrame(ctrlIn, ctrlBuf)
            if (helloAckType != MessageType.HELLO_ACK) {
                throw TransferException("UNEXPECTED_MESSAGE", "Expected HELLO_ACK, got $helloAckType")
            }
            val helloAck = ProtocolCodec.decodeJson<HelloAckPayload>(ctrlBuf, 0, helloAckLen)
            if (!helloAck.accepted) {
                throw TransferException("REJECTED", "Peer rejected HELLO")
            }
            val sessionTokenBytes = hexToBytes(helloAck.sessionToken)

            val offer = TransferOfferPayload(
                transferId = transferIdStr,
                mode = "raw",
                totalBytes = fileSize,
                files = listOf(FileEntry(fileId = 0L, relativePath = file.name, size = fileSize)),
            )
            ProtocolCodec.writeFrame(ctrlOut, MessageType.TRANSFER_OFFER, ProtocolCodec.encodeJson(offer))

            val (acceptType, acceptLen) = ProtocolCodec.readFrame(ctrlIn, ctrlBuf)
            when (acceptType) {
                MessageType.TRANSFER_ACCEPT -> {}
                MessageType.ERROR -> {
                    val err = ProtocolCodec.decodeJson<ErrorPayload>(ctrlBuf, 0, acceptLen)
                    throw TransferException(err.code, err.message)
                }
                else -> throw TransferException("UNEXPECTED_MESSAGE", "Expected TRANSFER_ACCEPT, got $acceptType")
            }
            val accept = ProtocolCodec.decodeJson<TransferAcceptPayload>(ctrlBuf, 0, acceptLen)
            if (!accept.accepted || accept.segments.isEmpty()) {
                throw TransferException("REJECTED", "Peer rejected TRANSFER_OFFER")
            }

            val transferIdBytes = uuidToBytes(transferUuid)
            val transferredCounter = AtomicLong(0L)
            val results = coroutineScope {
                accept.segments.map { seg ->
                    async(Dispatchers.IO) {
                        sendSegmentWorker(
                            address = address,
                            port = port,
                            file = file,
                            sessionTokenBytes = sessionTokenBytes,
                            transferIdBytes = transferIdBytes,
                            seg = seg,
                            wifiNetworkBinder = wifiNetworkBinder,
                            sslContext = sslContext,
                            transferredCounter = transferredCounter,
                            totalBytes = fileSize,
                            onProgress = onProgress,
                        )
                    }
                }.awaitAll()
            }

            try {
                val totalSent = results.sumOf { it.first }
                val lastDigest = results.last().second

                val (ackType, ackLen) = ProtocolCodec.readFrame(ctrlIn, ctrlBuf)
                when (ackType) {
                    MessageType.TRANSFER_ACK -> {
                        val ack = ProtocolCodec.decodeJson<TransferAckPayload>(ctrlBuf, 0, ackLen)
                        TransferResult(
                            transferId = ack.transferId,
                            file = file,
                            bytesTransferred = totalSent,
                            sha256 = lastDigest,
                            verified = ack.verified,
                        )
                    }
                    MessageType.ERROR -> {
                        val err = ProtocolCodec.decodeJson<ErrorPayload>(ctrlBuf, 0, ackLen)
                        throw TransferException(err.code, err.message)
                    }
                    else -> throw TransferException("UNEXPECTED_MESSAGE", "Expected TRANSFER_ACK, got $ackType")
                }
            } finally {
                results.forEach { (_, _, sock) -> runCatching { sock.close() } }
            }
        }
    }

    private fun sendSegmentWorker(
        address: InetAddress,
        port: Int,
        file: File,
        sessionTokenBytes: ByteArray,
        transferIdBytes: ByteArray,
        seg: SegmentAssignment,
        wifiNetworkBinder: WifiNetworkBinder?,
        sslContext: SSLContext? = null,
        transferredCounter: AtomicLong? = null,
        totalBytes: Long = 0L,
        onProgress: ((Long, Long) -> Unit)? = null,
    ): Triple<Long, ByteArray, Socket> {
        val workerSocket = connectSocket(
            address = address,
            port = port,
            wifiNetworkBinder = wifiNetworkBinder,
            sslContext = sslContext,
        )
        try {
            val workerOut = workerSocket.getOutputStream()
            val auth = WorkerAuthPayload(
                sessionToken = sessionTokenBytes,
                transferId = transferIdBytes,
                workerIndex = seg.workerIndex.toByte(),
            )
            ProtocolCodec.writeFrame(workerOut, MessageType.WORKER_AUTH, auth.encode())

            val chunkSize = ProtocolConstants.DEFAULT_CHUNK_SIZE
            val frameBuf = ByteArray(
                ProtocolConstants.HEADER_LEN + ProtocolConstants.DATA_CHUNK_HEADER_LEN + chunkSize,
            )
            val dataStart = ProtocolConstants.HEADER_LEN + ProtocolConstants.DATA_CHUNK_HEADER_LEN
            val digest = MessageDigest.getInstance("SHA-256")
            var offset = seg.startOffset
            var remaining = seg.endOffset - seg.startOffset

            RandomAccessFile(file, "r").use { raf ->
                raf.seek(seg.startOffset)
                while (remaining > 0) {
                    val toRead = minOf(remaining, chunkSize.toLong()).toInt()
                    val read = raf.read(frameBuf, dataStart, toRead)
                    if (read <= 0) {
                        throw TransferException("EOF", "Unexpected EOF while reading segment")
                    }
                    digest.update(frameBuf, dataStart, read)
                    val payloadLen = ProtocolConstants.DATA_CHUNK_HEADER_LEN + read
                    FrameHeader(MessageType.DATA_CHUNK, payloadLen).encodeInto(frameBuf, 0)
                    encodeDataChunkHeaderInto(
                        dest = frameBuf,
                        offset = ProtocolConstants.HEADER_LEN,
                        fileId = seg.fileId.toInt(),
                        byteOffset = offset,
                    )
                    workerOut.write(frameBuf, 0, ProtocolConstants.HEADER_LEN + payloadLen)
                    offset += read
                    remaining -= read
                    if (transferredCounter != null) {
                        onProgress?.invoke(transferredCounter.addAndGet(read.toLong()), totalBytes)
                    }
                }
            }
            workerOut.flush()

            val digestBytes = digest.digest()
            val complete = SegmentCompletePayload(
                fileId = seg.fileId.toInt(),
                workerIndex = seg.workerIndex.toByte(),
                sha256 = digestBytes,
            )
            ProtocolCodec.writeFrame(workerOut, MessageType.SEGMENT_COMPLETE, complete.encode())
            workerOut.flush()
            return Triple(seg.endOffset - seg.startOffset, digestBytes, workerSocket)
        } catch (e: Exception) {
            runCatching { workerSocket.close() }
            throw e
        }
    }

    suspend fun sendTarStream(
        address: InetAddress,
        port: Int,
        baseDir: File,
        files: List<File>,
        deviceId: String,
        deviceName: String,
        wifiNetworkBinder: WifiNetworkBinder? = null,
        sslContext: SSLContext? = null,
        onProgress: ((bytesTransferred: Long, totalBytes: Long) -> Unit)? = null,
    ): TransferResult = withContext(Dispatchers.IO) {
        val basePath = baseDir.toPath()
        val entries = files.mapIndexed { idx, f ->
            val rel = basePath.relativize(f.toPath()).toString().replace('\\', '/')
            FileEntry(fileId = idx.toLong(), relativePath = rel, size = f.length())
        }
        val totalTarBytes = TarStreamCodec.calculateTarStreamSize(entries)
        val transferUuid = UUID.randomUUID()
        val transferIdStr = transferUuid.toString()

        connectSocket(
            address = address,
            port = port,
            wifiNetworkBinder = wifiNetworkBinder,
            sslContext = sslContext,
        ).use { ctrlSocket ->
            val ctrlIn = DataInputStream(BufferedInputStream(ctrlSocket.getInputStream()))
            val ctrlOut = ctrlSocket.getOutputStream()
            val ctrlBuf = ByteArray(64 * 1024)

            val hello = HelloPayload(
                deviceId = deviceId,
                deviceName = deviceName,
                maxStreams = 1,
                chunkSize = ProtocolConstants.DEFAULT_CHUNK_SIZE,
            )
            ProtocolCodec.writeFrame(ctrlOut, MessageType.HELLO, ProtocolCodec.encodeJson(hello))

            val (helloAckType, helloAckLen) = ProtocolCodec.readFrame(ctrlIn, ctrlBuf)
            if (helloAckType != MessageType.HELLO_ACK) {
                throw TransferException("UNEXPECTED_MESSAGE", "Expected HELLO_ACK, got $helloAckType")
            }
            val helloAck = ProtocolCodec.decodeJson<HelloAckPayload>(ctrlBuf, 0, helloAckLen)
            val sessionTokenBytes = hexToBytes(helloAck.sessionToken)

            val offer = TransferOfferPayload(
                transferId = transferIdStr,
                mode = "tar_stream",
                totalBytes = totalTarBytes,
                files = entries,
            )
            ProtocolCodec.writeFrame(ctrlOut, MessageType.TRANSFER_OFFER, ProtocolCodec.encodeJson(offer))

            val (acceptType, acceptLen) = ProtocolCodec.readFrame(ctrlIn, ctrlBuf)
            if (acceptType != MessageType.TRANSFER_ACCEPT) {
                throw TransferException("UNEXPECTED_MESSAGE", "Expected TRANSFER_ACCEPT, got $acceptType")
            }
            val accept = ProtocolCodec.decodeJson<TransferAcceptPayload>(ctrlBuf, 0, acceptLen)
            if (!accept.accepted || accept.segments.size != 1) {
                throw TransferException("PROTOCOL_ERROR", "tar_stream requires exactly 1 segment")
            }

            val digestBytes: ByteArray
            var tarOffset = 0L

            connectSocket(
                address = address,
                port = port,
                wifiNetworkBinder = wifiNetworkBinder,
                sslContext = sslContext,
            ).use { workerSocket ->
                val workerOut = workerSocket.getOutputStream()
                val auth = WorkerAuthPayload(
                    sessionToken = sessionTokenBytes,
                    transferId = uuidToBytes(transferUuid),
                    workerIndex = 0,
                )
                ProtocolCodec.writeFrame(workerOut, MessageType.WORKER_AUTH, auth.encode())

                val chunkSize = ProtocolConstants.DEFAULT_CHUNK_SIZE
                val dataStart = ProtocolConstants.HEADER_LEN + ProtocolConstants.DATA_CHUNK_HEADER_LEN
                val frameBuf = ByteArray(dataStart + chunkSize)
                val digest = MessageDigest.getInstance("SHA-256")
                var streamPos = 0

                fun flushChunk() {
                    if (streamPos == 0) return
                    digest.update(frameBuf, dataStart, streamPos)
                    val payloadLen = ProtocolConstants.DATA_CHUNK_HEADER_LEN + streamPos
                    FrameHeader(MessageType.DATA_CHUNK, payloadLen).encodeInto(frameBuf, 0)
                    encodeDataChunkHeaderInto(
                        dest = frameBuf,
                        offset = ProtocolConstants.HEADER_LEN,
                        fileId = 0,
                        byteOffset = tarOffset,
                    )
                    workerOut.write(frameBuf, 0, ProtocolConstants.HEADER_LEN + payloadLen)
                    tarOffset += streamPos
                    streamPos = 0
                    onProgress?.invoke(tarOffset, totalTarBytes)
                }

                fun pushBytes(src: ByteArray, len: Int = src.size) {
                    var pos = 0
                    while (pos < len) {
                        val space = chunkSize - streamPos
                        val take = minOf(space, len - pos)
                        src.copyInto(frameBuf, dataStart + streamPos, pos, pos + take)
                        streamPos += take
                        pos += take
                        if (streamPos == chunkSize) {
                            flushChunk()
                        }
                    }
                }

                val fileReadBuf = ByteArray(64 * 1024)
                val zeroPad = ByteArray(TarStreamCodec.TAR_BLOCK_SIZE)

                for (i in files.indices) {
                    val f = files[i]
                    val entry = entries[i]
                    pushBytes(TarStreamCodec.encodeUstarHeader(entry.relativePath, entry.size))
                    FileInputStream(f).use { fis ->
                        while (true) {
                            val n = fis.read(fileReadBuf)
                            if (n <= 0) break
                            pushBytes(fileReadBuf, n)
                        }
                    }
                    val rem = (entry.size % TarStreamCodec.TAR_BLOCK_SIZE).toInt()
                    if (rem != 0) {
                        pushBytes(zeroPad, TarStreamCodec.TAR_BLOCK_SIZE - rem)
                    }
                }
                pushBytes(zeroPad)
                pushBytes(zeroPad)
                flushChunk()
                workerOut.flush()

                digestBytes = digest.digest()
                val complete = SegmentCompletePayload(
                    fileId = 0,
                    workerIndex = 0,
                    sha256 = digestBytes,
                )
                ProtocolCodec.writeFrame(workerOut, MessageType.SEGMENT_COMPLETE, complete.encode())
                workerOut.flush()

                val (ackType, ackLen) = ProtocolCodec.readFrame(ctrlIn, ctrlBuf)
                when (ackType) {
                    MessageType.TRANSFER_ACK -> {
                        val ack = ProtocolCodec.decodeJson<TransferAckPayload>(ctrlBuf, 0, ackLen)
                        TransferResult(
                            transferId = ack.transferId,
                            file = baseDir,
                            bytesTransferred = tarOffset,
                            sha256 = digestBytes,
                            verified = ack.verified,
                        )
                    }
                    MessageType.ERROR -> {
                        val err = ProtocolCodec.decodeJson<ErrorPayload>(ctrlBuf, 0, ackLen)
                        throw TransferException(err.code, err.message)
                    }
                    else -> throw TransferException("UNEXPECTED_MESSAGE", "Expected TRANSFER_ACK, got $ackType")
                }
            }
        }
    }
}

class SingleStreamTransferServer(
    private val outputDir: File,
    port: Int = 0,
    private val stagingDir: File? = null,
    private val sslContext: SSLContext? = null,
    private val onTransferStarted: ((fileName: String, totalBytes: Long, activeStreams: Int) -> Unit)? = null,
    private val onProgress: ((fileName: String, bytesTransferred: Long, totalBytes: Long, activeStreams: Int) -> Unit)? = null,
    private val onFileReceived: ((file: File, relativePath: String) -> Unit)? = null,
    private val onTransferCompleted: ((fileName: String, totalBytes: Long, activeStreams: Int) -> Unit)? = null,
    private val onError: ((String) -> Unit)? = null,
) {
    private val serverSocket: ServerSocket = if (sslContext != null) {
        TunedSocketFactory.createBoundTlsServerSocket(port, sslContext)
    } else {
        TunedSocketFactory.createBoundServerSocket(port)
    }
    private val pendingWorkers = ConcurrentHashMap<WorkerKey, CompletableDeferred<Pair<Socket, DataInputStream>>>()
    private val secureRandom = SecureRandom()

    val localPort: Int
        get() = serverSocket.localPort

    fun close() {
        serverSocket.close()
    }

    suspend fun run(scope: CoroutineScope) = withContext(Dispatchers.IO) {
        while (!serverSocket.isClosed) {
            val socket = try {
                TunedSocketFactory.acceptTunedSocket(serverSocket)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                break
            }

            scope.launch(Dispatchers.IO) {
                try {
                    (socket as? SSLSocket)?.startHandshake()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    onError?.invoke("TLS handshake error: ${e.javaClass.simpleName}: ${e.message}")
                    try { socket.close() } catch (_: Exception) {}
                    return@launch
                }
                handleConnection(socket)
            }
        }
    }

    private suspend fun handleConnection(socket: Socket) {
        try {
            val input = DataInputStream(BufferedInputStream(socket.getInputStream()))
            val buf = ByteArray(64 * 1024)
            val (msgType, payloadLen) = ProtocolCodec.readFrame(input, buf)

            when (msgType) {
                MessageType.HELLO -> {
                    val hello = ProtocolCodec.decodeJson<HelloPayload>(buf, 0, payloadLen)
                    socket.use { ctrlSocket ->
                        handleControlStream(ctrlSocket, input, hello, buf)
                    }
                }
                MessageType.WORKER_AUTH -> {
                    val auth = WorkerAuthPayload.decode(buf, 0, payloadLen)
                    val key = WorkerKey(
                        sessionTokenHex = bytesToHex(auth.sessionToken),
                        transferIdHex = bytesToHex(auth.transferId),
                        workerIndex = auth.workerIndex.toInt() and 0xFF,
                    )
                    val deferred = pendingWorkers.remove(key)
                    if (deferred != null) {
                        deferred.complete(socket to input)
                    } else {
                        socket.close()
                    }
                }
                else -> socket.close()
            }
        } catch (e: CancellationException) {
            socket.close()
            throw e
        } catch (_: Exception) {
            socket.close()
        }
    }

    private suspend fun handleControlStream(
        ctrlSocket: Socket,
        ctrlIn: DataInputStream,
        hello: HelloPayload,
        ctrlBuf: ByteArray,
    ) {
        val ctrlOut = ctrlSocket.getOutputStream()
        val sessionTokenBytes = ByteArray(32)
        secureRandom.nextBytes(sessionTokenBytes)
        val sessionTokenHex = bytesToHex(sessionTokenBytes)
        val agreedStreams = hello.maxStreams.coerceIn(1, MAX_PARALLEL_STREAMS)

        val helloAck = HelloAckPayload(
            accepted = true,
            sessionToken = sessionTokenHex,
            agreedStreams = agreedStreams,
            agreedChunkSize = ProtocolConstants.DEFAULT_CHUNK_SIZE,
        )
        ProtocolCodec.writeFrame(ctrlOut, MessageType.HELLO_ACK, ProtocolCodec.encodeJson(helloAck))

        val (offerType, offerLen) = ProtocolCodec.readFrame(ctrlIn, ctrlBuf)
        if (offerType != MessageType.TRANSFER_OFFER) {
            return
        }
        val offer = ProtocolCodec.decodeJson<TransferOfferPayload>(ctrlBuf, 0, offerLen)
        val transferUuid = UUID.fromString(offer.transferId)
        val transferIdHex = bytesToHex(uuidToBytes(transferUuid))

        when (offer.mode) {
            "raw" -> {
                if (offer.files.size != 1) {
                    val err = ErrorPayload("UNSUPPORTED_MODE", "raw mode requires exactly 1 file")
                    ProtocolCodec.writeFrame(ctrlOut, MessageType.ERROR, ProtocolCodec.encodeJson(err))
                    return
                }
                val fileEntry = offer.files[0]
                val safeRel = FilePreAllocator.sanitizeRelativePath(fileEntry.relativePath)
                val destFile = File(outputDir, safeRel)
                val segments = computeSegments("raw", fileEntry.fileId, fileEntry.size, agreedStreams)

                val useStaging = segments.size > 1
                val writeTargetFile = if (useStaging) {
                    val dir = stagingDir ?: File(outputDir, ".staging")
                    StagingStorageManager.createStagingFile(dir, offer.transferId, safeRel, fileEntry.size)
                } else {
                    FilePreAllocator.preAllocate(destFile, fileEntry.size)
                    destFile
                }

                val workerDeferreds = segments.map { seg ->
                    val key = WorkerKey(sessionTokenHex, transferIdHex, seg.workerIndex)
                    val deferred = CompletableDeferred<Pair<Socket, DataInputStream>>()
                    pendingWorkers[key] = deferred
                    seg to deferred
                }

                val accept = TransferAcceptPayload(
                    transferId = offer.transferId,
                    accepted = true,
                    segments = segments,
                )
                ProtocolCodec.writeFrame(
                    ctrlOut,
                    MessageType.TRANSFER_ACCEPT,
                    ProtocolCodec.encodeJson(accept),
                )

                val workers = workerDeferreds.map { (seg, def) -> seg to def.await() }
                onTransferStarted?.invoke(safeRel, fileEntry.size, segments.size)
                try {
                    receiveParallelSegments(
                        destFile = writeTargetFile,
                        workers = workers,
                        onProgress = { bytesReceived ->
                            onProgress?.invoke(safeRel, bytesReceived, fileEntry.size, segments.size)
                        },
                    )
                    if (useStaging) {
                        StagingStorageManager.publishStagedFileToFile(writeTargetFile, destFile)
                    }
                    onFileReceived?.invoke(destFile, safeRel)
                    onTransferCompleted?.invoke(safeRel, fileEntry.size, segments.size)
                    val ack = TransferAckPayload(transferId = offer.transferId, verified = true)
                    ProtocolCodec.writeFrame(ctrlOut, MessageType.TRANSFER_ACK, ProtocolCodec.encodeJson(ack))
                } catch (e: CancellationException) {
                    writeTargetFile.delete()
                    throw e
                } catch (e: TransferException) {
                    writeTargetFile.delete()
                    val err = ErrorPayload(e.code, e.message ?: "Transfer failed")
                    ProtocolCodec.writeFrame(ctrlOut, MessageType.ERROR, ProtocolCodec.encodeJson(err))
                } catch (e: Exception) {
                    writeTargetFile.delete()
                    val err = ErrorPayload("TRANSFER_FAILED", e.message ?: "Transfer failed")
                    ProtocolCodec.writeFrame(ctrlOut, MessageType.ERROR, ProtocolCodec.encodeJson(err))
                } finally {
                    workers.forEach { (_, pair) -> runCatching { pair.first.close() } }
                }
            }
            "tar_stream" -> {
                val segments = computeSegments("tar_stream", 0L, offer.totalBytes, 1)
                val key = WorkerKey(sessionTokenHex, transferIdHex, 0)
                val workerDeferred = CompletableDeferred<Pair<Socket, DataInputStream>>()
                pendingWorkers[key] = workerDeferred

                val accept = TransferAcceptPayload(
                    transferId = offer.transferId,
                    accepted = true,
                    segments = segments,
                )
                ProtocolCodec.writeFrame(
                    ctrlOut,
                    MessageType.TRANSFER_ACCEPT,
                    ProtocolCodec.encodeJson(accept),
                )

                val (workerSocket, workerIn) = workerDeferred.await()
                val tarLabel = "${offer.files.size} files (TAR)"
                onTransferStarted?.invoke(tarLabel, offer.totalBytes, 1)
                try {
                    workerSocket.use {
                        receiveTarStream(
                            workerIn = workerIn,
                            outputDir = outputDir,
                            expectedBytes = offer.totalBytes,
                            onProgress = { bytesReceived ->
                                onProgress?.invoke(tarLabel, bytesReceived, offer.totalBytes, 1)
                            },
                        )
                    }
                    for (entry in offer.files) {
                        val safeRel = FilePreAllocator.sanitizeRelativePath(entry.relativePath)
                        val extracted = File(outputDir, safeRel)
                        if (extracted.exists() && extracted.isFile) {
                            onFileReceived?.invoke(extracted, safeRel)
                        }
                    }
                    onTransferCompleted?.invoke(tarLabel, offer.totalBytes, 1)
                    val ack = TransferAckPayload(transferId = offer.transferId, verified = true)
                    ProtocolCodec.writeFrame(ctrlOut, MessageType.TRANSFER_ACK, ProtocolCodec.encodeJson(ack))
                } catch (e: CancellationException) {
                    throw e
                } catch (e: TransferException) {
                    val err = ErrorPayload(e.code, e.message ?: "Transfer failed")
                    ProtocolCodec.writeFrame(ctrlOut, MessageType.ERROR, ProtocolCodec.encodeJson(err))
                } catch (e: Exception) {
                    val err = ErrorPayload("TRANSFER_FAILED", e.message ?: "Transfer failed")
                    ProtocolCodec.writeFrame(ctrlOut, MessageType.ERROR, ProtocolCodec.encodeJson(err))
                }
            }
            else -> {
                val err = ErrorPayload("UNSUPPORTED_MODE", "Unsupported mode: ${offer.mode}")
                ProtocolCodec.writeFrame(ctrlOut, MessageType.ERROR, ProtocolCodec.encodeJson(err))
            }
        }
    }

    companion object {
        private const val BOUNDED_QUEUE_CAPACITY = 8
        const val PARALLEL_THRESHOLD_BYTES = 16L * 1024L * 1024L
        const val MAX_PARALLEL_STREAMS = 4

        fun computeSegments(
            mode: String,
            fileId: Long,
            totalBytes: Long,
            agreedStreams: Int,
        ): List<SegmentAssignment> {
            val streams = agreedStreams.coerceIn(1, MAX_PARALLEL_STREAMS)
            if (mode == "tar_stream" || totalBytes <= PARALLEL_THRESHOLD_BYTES || streams <= 1) {
                return listOf(
                    SegmentAssignment(
                        fileId = fileId,
                        workerIndex = 0,
                        startOffset = 0L,
                        endOffset = totalBytes,
                    ),
                )
            }
            val baseLen = totalBytes / streams
            val segments = ArrayList<SegmentAssignment>(streams)
            var offset = 0L
            for (idx in 0 until streams) {
                val end = if (idx == streams - 1) totalBytes else offset + baseLen
                segments.add(
                    SegmentAssignment(
                        fileId = fileId,
                        workerIndex = idx,
                        startOffset = offset,
                        endOffset = end,
                    ),
                )
                offset = end
            }
            return segments
        }

        suspend fun receiveParallelSegments(
            destFile: File,
            workers: List<Pair<SegmentAssignment, Pair<Socket, DataInputStream>>>,
            onProgress: ((bytesReceived: Long) -> Unit)? = null,
        ) = coroutineScope {
            val bufferSize = ProtocolConstants.DATA_CHUNK_HEADER_LEN + ProtocolConstants.DEFAULT_CHUNK_SIZE
            val poolSize = BOUNDED_QUEUE_CAPACITY * workers.size.coerceAtLeast(1) + workers.size
            val freeBuffers = Channel<ByteArray>(poolSize)
            repeat(poolSize) {
                freeBuffers.trySend(ByteArray(bufferSize))
            }
            val writeQueue = Channel<ChunkItem>(BOUNDED_QUEUE_CAPACITY * workers.size.coerceAtLeast(1))

            val writerJob = launch(Dispatchers.IO) {
                RandomAccessFile(destFile, "rw").use { raf ->
                    var currentPos = 0L
                    for (item in writeQueue) {
                        try {
                            if (item.byteOffset != currentPos) {
                                raf.seek(item.byteOffset)
                                currentPos = item.byteOffset
                            }
                            raf.write(
                                item.buffer,
                                ProtocolConstants.DATA_CHUNK_HEADER_LEN,
                                item.dataLength,
                            )
                            currentPos += item.dataLength
                        } finally {
                            freeBuffers.trySend(item.buffer)
                        }
                    }
                }
            }

            try {
                val totalReceived = AtomicLong(0L)
                val readerJobs = workers.map { (seg, pair) ->
                    async(Dispatchers.IO) {
                        val workerIn = pair.second
                        val digest = MessageDigest.getInstance("SHA-256")
                        var receivedBytes = 0L
                        val expectedBytes = seg.endOffset - seg.startOffset
                        val segmentComplete: SegmentCompletePayload

                        while (true) {
                            val buf = freeBuffers.receive()
                            val (msgType, payloadLen) = try {
                                ProtocolCodec.readFrame(workerIn, buf)
                            } catch (e: Exception) {
                                freeBuffers.trySend(buf)
                                throw e
                            }

                            when (msgType) {
                                MessageType.DATA_CHUNK -> {
                                    if (payloadLen < ProtocolConstants.DATA_CHUNK_HEADER_LEN) {
                                        freeBuffers.trySend(buf)
                                        throw TransferException("PROTOCOL_ERROR", "DATA_CHUNK payload too small")
                                    }
                                    val fileId = decodeIntBE(buf, 0)
                                    if (fileId != seg.fileId.toInt()) {
                                        freeBuffers.trySend(buf)
                                        throw TransferException("PROTOCOL_ERROR", "Unexpected file_id: $fileId")
                                    }
                                    val byteOffset = decodeLongBE(buf, 4)
                                    val dataLen = payloadLen - ProtocolConstants.DATA_CHUNK_HEADER_LEN
                                    digest.update(buf, ProtocolConstants.DATA_CHUNK_HEADER_LEN, dataLen)
                                    receivedBytes += dataLen
                                    writeQueue.send(ChunkItem(buf, byteOffset, dataLen))
                                    onProgress?.invoke(totalReceived.addAndGet(dataLen.toLong()))
                                }
                                MessageType.SEGMENT_COMPLETE -> {
                                    segmentComplete = SegmentCompletePayload.decode(buf, 0, payloadLen)
                                    freeBuffers.trySend(buf)
                                    break
                                }
                                else -> {
                                    freeBuffers.trySend(buf)
                                    throw TransferException("UNEXPECTED_MESSAGE", "Unexpected frame: $msgType")
                                }
                            }
                        }

                        if (receivedBytes != expectedBytes) {
                            throw TransferException(
                                "SIZE_MISMATCH",
                                "Expected $expectedBytes bytes, received $receivedBytes",
                            )
                        }
                        if (segmentComplete.fileId != seg.fileId.toInt() ||
                            (segmentComplete.workerIndex.toInt() and 0xFF) != seg.workerIndex
                        ) {
                            throw TransferException("PROTOCOL_ERROR", "SEGMENT_COMPLETE metadata mismatch")
                        }
                        val computed = digest.digest()
                        if (!computed.contentEquals(segmentComplete.sha256)) {
                            throw TransferException(
                                "SEGMENT_HASH_MISMATCH",
                                "SHA-256 mismatch on file_id ${seg.fileId} worker ${seg.workerIndex}",
                            )
                        }
                    }
                }
                readerJobs.awaitAll()
            } finally {
                writeQueue.close()
            }

            writerJob.join()
        }

        suspend fun receiveTarStream(
            workerIn: DataInputStream,
            outputDir: File,
            expectedBytes: Long,
            onProgress: ((bytesReceived: Long) -> Unit)? = null,
        ): ByteArray = coroutineScope {
            val bufferSize = ProtocolConstants.DATA_CHUNK_HEADER_LEN + ProtocolConstants.DEFAULT_CHUNK_SIZE
            val freeBuffers = Channel<ByteArray>(BOUNDED_QUEUE_CAPACITY + 1)
            repeat(BOUNDED_QUEUE_CAPACITY + 1) {
                freeBuffers.trySend(ByteArray(bufferSize))
            }
            val writeQueue = Channel<ChunkItem>(BOUNDED_QUEUE_CAPACITY)

            val extractorJob = launch(Dispatchers.IO) {
                val extractor = TarStreamExtractor(outputDir)
                for (item in writeQueue) {
                    try {
                        extractor.feed(
                            item.buffer,
                            ProtocolConstants.DATA_CHUNK_HEADER_LEN,
                            item.dataLength,
                        )
                    } finally {
                        freeBuffers.trySend(item.buffer)
                    }
                }
                extractor.finish()
            }

            val digest = MessageDigest.getInstance("SHA-256")
            var receivedBytes = 0L
            val segmentComplete: SegmentCompletePayload

            try {
                while (true) {
                    val buf = freeBuffers.receive()
                    val (msgType, payloadLen) = try {
                        ProtocolCodec.readFrame(workerIn, buf)
                    } catch (e: Exception) {
                        freeBuffers.trySend(buf)
                        throw e
                    }

                    when (msgType) {
                        MessageType.DATA_CHUNK -> {
                            val dataLen = payloadLen - ProtocolConstants.DATA_CHUNK_HEADER_LEN
                            digest.update(buf, ProtocolConstants.DATA_CHUNK_HEADER_LEN, dataLen)
                            receivedBytes += dataLen
                            writeQueue.send(ChunkItem(buf, 0L, dataLen))
                            onProgress?.invoke(receivedBytes)
                        }
                        MessageType.SEGMENT_COMPLETE -> {
                            segmentComplete = SegmentCompletePayload.decode(buf, 0, payloadLen)
                            freeBuffers.trySend(buf)
                            break
                        }
                        else -> {
                            freeBuffers.trySend(buf)
                            throw TransferException("UNEXPECTED_MESSAGE", "Unexpected frame: $msgType")
                        }
                    }
                }
            } finally {
                writeQueue.close()
            }

            extractorJob.join()

            if (receivedBytes != expectedBytes) {
                throw TransferException(
                    "SIZE_MISMATCH",
                    "Expected $expectedBytes tar bytes, received $receivedBytes",
                )
            }
            val computed = digest.digest()
            if (!computed.contentEquals(segmentComplete.sha256)) {
                throw TransferException(
                    "SEGMENT_HASH_MISMATCH",
                    "SHA-256 mismatch on tar_stream",
                )
            }
            computed
        }

        /**
         * Receives a single segment using a bounded backpressure queue (capacity 8)
         * and a recycled buffer pool for zero per-chunk heap allocation.
         */
        suspend fun receiveSegmentToFile(
            workerIn: DataInputStream,
            destFile: File,
            expectedFileId: Int,
            expectedWorkerIndex: Int,
            expectedBytes: Long,
        ): ByteArray = coroutineScope {
            val bufferSize = ProtocolConstants.DATA_CHUNK_HEADER_LEN + ProtocolConstants.DEFAULT_CHUNK_SIZE
            val freeBuffers = Channel<ByteArray>(BOUNDED_QUEUE_CAPACITY + 1)
            repeat(BOUNDED_QUEUE_CAPACITY + 1) {
                freeBuffers.trySend(ByteArray(bufferSize))
            }
            val writeQueue = Channel<ChunkItem>(BOUNDED_QUEUE_CAPACITY)

            val writerJob = launch(Dispatchers.IO) {
                RandomAccessFile(destFile, "rw").use { raf ->
                    var currentPos = 0L
                    for (item in writeQueue) {
                        try {
                            if (item.byteOffset != currentPos) {
                                raf.seek(item.byteOffset)
                                currentPos = item.byteOffset
                            }
                            raf.write(
                                item.buffer,
                                ProtocolConstants.DATA_CHUNK_HEADER_LEN,
                                item.dataLength,
                            )
                            currentPos += item.dataLength
                        } finally {
                            freeBuffers.trySend(item.buffer)
                        }
                    }
                }
            }

            val digest = MessageDigest.getInstance("SHA-256")
            var receivedBytes = 0L
            val segmentComplete: SegmentCompletePayload

            try {
                while (true) {
                    val buf = freeBuffers.receive()
                    val (msgType, payloadLen) = try {
                        ProtocolCodec.readFrame(workerIn, buf)
                    } catch (e: Exception) {
                        freeBuffers.trySend(buf)
                        throw e
                    }

                    when (msgType) {
                        MessageType.DATA_CHUNK -> {
                            if (payloadLen < ProtocolConstants.DATA_CHUNK_HEADER_LEN) {
                                freeBuffers.trySend(buf)
                                throw TransferException("PROTOCOL_ERROR", "DATA_CHUNK payload too small")
                            }
                            val fileId = decodeIntBE(buf, 0)
                            if (fileId != expectedFileId) {
                                freeBuffers.trySend(buf)
                                throw TransferException("PROTOCOL_ERROR", "Unexpected file_id: $fileId")
                            }
                            val byteOffset = decodeLongBE(buf, 4)
                            val dataLen = payloadLen - ProtocolConstants.DATA_CHUNK_HEADER_LEN
                            digest.update(buf, ProtocolConstants.DATA_CHUNK_HEADER_LEN, dataLen)
                            receivedBytes += dataLen
                            writeQueue.send(ChunkItem(buf, byteOffset, dataLen))
                        }
                        MessageType.SEGMENT_COMPLETE -> {
                            segmentComplete = SegmentCompletePayload.decode(buf, 0, payloadLen)
                            freeBuffers.trySend(buf)
                            break
                        }
                        else -> {
                            freeBuffers.trySend(buf)
                            throw TransferException("UNEXPECTED_MESSAGE", "Unexpected frame: $msgType")
                        }
                    }
                }
            } finally {
                writeQueue.close()
            }

            writerJob.join()

            if (receivedBytes != expectedBytes) {
                throw TransferException(
                    "SIZE_MISMATCH",
                    "Expected $expectedBytes bytes, received $receivedBytes",
                )
            }
            if (segmentComplete.fileId != expectedFileId ||
                (segmentComplete.workerIndex.toInt() and 0xFF) != expectedWorkerIndex
            ) {
                throw TransferException("PROTOCOL_ERROR", "SEGMENT_COMPLETE metadata mismatch")
            }

            val computed = digest.digest()
            if (!computed.contentEquals(segmentComplete.sha256)) {
                throw TransferException(
                    "SEGMENT_HASH_MISMATCH",
                    "SHA-256 mismatch on file_id $expectedFileId worker $expectedWorkerIndex",
                )
            }
            computed
        }
    }
}

private fun encodeDataChunkHeaderInto(
    dest: ByteArray,
    offset: Int,
    fileId: Int,
    byteOffset: Long,
) {
    dest[offset] = ((fileId ushr 24) and 0xFF).toByte()
    dest[offset + 1] = ((fileId ushr 16) and 0xFF).toByte()
    dest[offset + 2] = ((fileId ushr 8) and 0xFF).toByte()
    dest[offset + 3] = (fileId and 0xFF).toByte()

    dest[offset + 4] = ((byteOffset ushr 56) and 0xFF).toByte()
    dest[offset + 5] = ((byteOffset ushr 48) and 0xFF).toByte()
    dest[offset + 6] = ((byteOffset ushr 40) and 0xFF).toByte()
    dest[offset + 7] = ((byteOffset ushr 32) and 0xFF).toByte()
    dest[offset + 8] = ((byteOffset ushr 24) and 0xFF).toByte()
    dest[offset + 9] = ((byteOffset ushr 16) and 0xFF).toByte()
    dest[offset + 10] = ((byteOffset ushr 8) and 0xFF).toByte()
    dest[offset + 11] = (byteOffset and 0xFF).toByte()
}

private fun decodeIntBE(bytes: ByteArray, offset: Int): Int =
    ((bytes[offset].toInt() and 0xFF) shl 24) or
        ((bytes[offset + 1].toInt() and 0xFF) shl 16) or
        ((bytes[offset + 2].toInt() and 0xFF) shl 8) or
        (bytes[offset + 3].toInt() and 0xFF)

private fun decodeLongBE(bytes: ByteArray, offset: Int): Long =
    ((bytes[offset].toLong() and 0xFF) shl 56) or
        ((bytes[offset + 1].toLong() and 0xFF) shl 48) or
        ((bytes[offset + 2].toLong() and 0xFF) shl 40) or
        ((bytes[offset + 3].toLong() and 0xFF) shl 32) or
        ((bytes[offset + 4].toLong() and 0xFF) shl 24) or
        ((bytes[offset + 5].toLong() and 0xFF) shl 16) or
        ((bytes[offset + 6].toLong() and 0xFF) shl 8) or
        (bytes[offset + 7].toLong() and 0xFF)

private fun uuidToBytes(uuid: UUID): ByteArray {
    val out = ByteArray(16)
    val msb = uuid.mostSignificantBits
    val lsb = uuid.leastSignificantBits
    for (i in 0 until 8) {
        out[i] = ((msb ushr (56 - i * 8)) and 0xFF).toByte()
        out[8 + i] = ((lsb ushr (56 - i * 8)) and 0xFF).toByte()
    }
    return out
}

private fun bytesToHex(bytes: ByteArray): String =
    bytes.joinToString("") { "%02x".format(it) }

private fun hexToBytes(hex: String): ByteArray {
    require(hex.length % 2 == 0) { "Hex string must have even length" }
    return ByteArray(hex.length / 2) { i ->
        hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
}
