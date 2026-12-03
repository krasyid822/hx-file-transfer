package com.lanxfer.network

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.DataInputStream
import java.io.OutputStream

object ProtocolConstants {
    val MAGIC: ByteArray = byteArrayOf(0x4C, 0x58, 0x46, 0x52) // "LXFR"
    const val PROTOCOL_VERSION: Byte = 0x01
    const val HEADER_LEN: Int = 10
    const val MAX_PAYLOAD_LEN: Int = 4_194_304 // 4 MB
    const val DEFAULT_CHUNK_SIZE: Int = 524_288 // 512 KB

    const val WORKER_AUTH_LEN: Int = 49
    const val DATA_CHUNK_HEADER_LEN: Int = 12
    const val SEGMENT_COMPLETE_LEN: Int = 37
}

sealed class ProtocolException(message: String) : Exception(message) {
    class InvalidMagic(magic: ByteArray) :
        ProtocolException("Invalid magic bytes: ${magic.joinToString(" ") { "%02X".format(it) }}")

    class UnsupportedVersion(version: Byte) :
        ProtocolException("Unsupported protocol version: 0x%02X".format(version))

    class UnknownMessageType(code: Byte) :
        ProtocolException("Unknown message type: 0x%02X".format(code))

    class PayloadTooLarge(length: Int) :
        ProtocolException("Payload length $length exceeds maximum ${ProtocolConstants.MAX_PAYLOAD_LEN}")

    class InvalidPayloadLength(expected: Int, actual: Int) :
        ProtocolException("Invalid payload length: expected $expected, got $actual")
}

enum class MessageType(val code: Byte) {
    HELLO(0x01),
    HELLO_ACK(0x02),
    TRANSFER_OFFER(0x03),
    TRANSFER_ACCEPT(0x04),
    WORKER_AUTH(0x05),
    DATA_CHUNK(0x06),
    SEGMENT_COMPLETE(0x07),
    TRANSFER_ACK(0x08),
    ERROR(0xFF.toByte());

    companion object {
        fun fromCode(code: Byte): MessageType =
            entries.firstOrNull { it.code == code }
                ?: throw ProtocolException.UnknownMessageType(code)
    }
}

data class FrameHeader(
    val messageType: MessageType,
    val payloadLength: Int,
) {
    init {
        if (payloadLength < 0 || payloadLength > ProtocolConstants.MAX_PAYLOAD_LEN) {
            throw ProtocolException.PayloadTooLarge(payloadLength)
        }
    }

    fun encodeInto(dest: ByteArray, offset: Int = 0) {
        dest[offset] = ProtocolConstants.MAGIC[0]
        dest[offset + 1] = ProtocolConstants.MAGIC[1]
        dest[offset + 2] = ProtocolConstants.MAGIC[2]
        dest[offset + 3] = ProtocolConstants.MAGIC[3]
        dest[offset + 4] = ProtocolConstants.PROTOCOL_VERSION
        dest[offset + 5] = messageType.code
        dest[offset + 6] = ((payloadLength ushr 24) and 0xFF).toByte()
        dest[offset + 7] = ((payloadLength ushr 16) and 0xFF).toByte()
        dest[offset + 8] = ((payloadLength ushr 8) and 0xFF).toByte()
        dest[offset + 9] = (payloadLength and 0xFF).toByte()
    }

    fun encode(): ByteArray {
        val out = ByteArray(ProtocolConstants.HEADER_LEN)
        encodeInto(out, 0)
        return out
    }

    companion object {
        fun decode(bytes: ByteArray, offset: Int = 0): FrameHeader {
            if (bytes.size - offset < ProtocolConstants.HEADER_LEN) {
                throw ProtocolException.InvalidPayloadLength(
                    ProtocolConstants.HEADER_LEN,
                    bytes.size - offset,
                )
            }
            for (i in 0 until 4) {
                if (bytes[offset + i] != ProtocolConstants.MAGIC[i]) {
                    throw ProtocolException.InvalidMagic(bytes.copyOfRange(offset, offset + 4))
                }
            }
            val version = bytes[offset + 4]
            if (version != ProtocolConstants.PROTOCOL_VERSION) {
                throw ProtocolException.UnsupportedVersion(version)
            }
            val msgType = MessageType.fromCode(bytes[offset + 5])
            val payloadLen =
                ((bytes[offset + 6].toInt() and 0xFF) shl 24) or
                    ((bytes[offset + 7].toInt() and 0xFF) shl 16) or
                    ((bytes[offset + 8].toInt() and 0xFF) shl 8) or
                    (bytes[offset + 9].toInt() and 0xFF)
            if (payloadLen < 0 || payloadLen > ProtocolConstants.MAX_PAYLOAD_LEN) {
                throw ProtocolException.PayloadTooLarge(payloadLen)
            }
            return FrameHeader(msgType, payloadLen)
        }
    }
}

@Serializable
data class HelloPayload(
    @SerialName("device_id") val deviceId: String,
    @SerialName("device_name") val deviceName: String,
    @SerialName("max_streams") val maxStreams: Int,
    @SerialName("chunk_size") val chunkSize: Int,
)

@Serializable
data class HelloAckPayload(
    @SerialName("accepted") val accepted: Boolean,
    @SerialName("session_token") val sessionToken: String,
    @SerialName("agreed_streams") val agreedStreams: Int,
    @SerialName("agreed_chunk_size") val agreedChunkSize: Int,
)

@Serializable
data class FileEntry(
    @SerialName("file_id") val fileId: Long,
    @SerialName("relative_path") val relativePath: String,
    @SerialName("size") val size: Long,
)

@Serializable
data class TransferOfferPayload(
    @SerialName("transfer_id") val transferId: String,
    @SerialName("mode") val mode: String,
    @SerialName("total_bytes") val totalBytes: Long,
    @SerialName("files") val files: List<FileEntry>,
)

@Serializable
data class SegmentAssignment(
    @SerialName("file_id") val fileId: Long,
    @SerialName("worker_index") val workerIndex: Int,
    @SerialName("start_offset") val startOffset: Long,
    @SerialName("end_offset") val endOffset: Long,
)

@Serializable
data class TransferAcceptPayload(
    @SerialName("transfer_id") val transferId: String,
    @SerialName("accepted") val accepted: Boolean,
    @SerialName("segments") val segments: List<SegmentAssignment>,
)

@Serializable
data class TransferAckPayload(
    @SerialName("transfer_id") val transferId: String,
    @SerialName("verified") val verified: Boolean,
)

@Serializable
data class ErrorPayload(
    @SerialName("code") val code: String,
    @SerialName("message") val message: String,
)

class WorkerAuthPayload(
    val sessionToken: ByteArray,
    val transferId: ByteArray,
    val workerIndex: Byte,
) {
    init {
        require(sessionToken.size == 32) { "sessionToken must be 32 bytes" }
        require(transferId.size == 16) { "transferId must be 16 bytes" }
    }

    fun encode(): ByteArray {
        val out = ByteArray(ProtocolConstants.WORKER_AUTH_LEN)
        sessionToken.copyInto(out, 0)
        transferId.copyInto(out, 32)
        out[48] = workerIndex
        return out
    }

    companion object {
        fun decode(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size - offset): WorkerAuthPayload {
            if (length != ProtocolConstants.WORKER_AUTH_LEN) {
                throw ProtocolException.InvalidPayloadLength(ProtocolConstants.WORKER_AUTH_LEN, length)
            }
            return WorkerAuthPayload(
                sessionToken = bytes.copyOfRange(offset, offset + 32),
                transferId = bytes.copyOfRange(offset + 32, offset + 48),
                workerIndex = bytes[offset + 48],
            )
        }
    }
}

class DataChunkPayload(
    val fileId: Int,
    val byteOffset: Long,
    val data: ByteArray,
) {
    fun encodeFrame(): ByteArray {
        val payloadLen = ProtocolConstants.DATA_CHUNK_HEADER_LEN + data.size
        val header = FrameHeader(MessageType.DATA_CHUNK, payloadLen)
        val out = ByteArray(ProtocolConstants.HEADER_LEN + payloadLen)
        header.encodeInto(out, 0)
        encodePayloadInto(out, ProtocolConstants.HEADER_LEN)
        return out
    }

    fun encodePayloadInto(dest: ByteArray, offset: Int) {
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

        data.copyInto(dest, offset + ProtocolConstants.DATA_CHUNK_HEADER_LEN)
    }

    companion object {
        fun decodePayload(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size - offset): DataChunkPayload {
            if (length < ProtocolConstants.DATA_CHUNK_HEADER_LEN) {
                throw ProtocolException.InvalidPayloadLength(ProtocolConstants.DATA_CHUNK_HEADER_LEN, length)
            }
            val fileId =
                ((bytes[offset].toInt() and 0xFF) shl 24) or
                    ((bytes[offset + 1].toInt() and 0xFF) shl 16) or
                    ((bytes[offset + 2].toInt() and 0xFF) shl 8) or
                    (bytes[offset + 3].toInt() and 0xFF)

            val byteOffset =
                ((bytes[offset + 4].toLong() and 0xFF) shl 56) or
                    ((bytes[offset + 5].toLong() and 0xFF) shl 48) or
                    ((bytes[offset + 6].toLong() and 0xFF) shl 40) or
                    ((bytes[offset + 7].toLong() and 0xFF) shl 32) or
                    ((bytes[offset + 8].toLong() and 0xFF) shl 24) or
                    ((bytes[offset + 9].toLong() and 0xFF) shl 16) or
                    ((bytes[offset + 10].toLong() and 0xFF) shl 8) or
                    (bytes[offset + 11].toLong() and 0xFF)

            val data = bytes.copyOfRange(offset + ProtocolConstants.DATA_CHUNK_HEADER_LEN, offset + length)
            return DataChunkPayload(fileId, byteOffset, data)
        }
    }
}

class SegmentCompletePayload(
    val fileId: Int,
    val workerIndex: Byte,
    val sha256: ByteArray,
) {
    init {
        require(sha256.size == 32) { "sha256 must be 32 bytes" }
    }

    fun encode(): ByteArray {
        val out = ByteArray(ProtocolConstants.SEGMENT_COMPLETE_LEN)
        out[0] = ((fileId ushr 24) and 0xFF).toByte()
        out[1] = ((fileId ushr 16) and 0xFF).toByte()
        out[2] = ((fileId ushr 8) and 0xFF).toByte()
        out[3] = (fileId and 0xFF).toByte()
        out[4] = workerIndex
        sha256.copyInto(out, 5)
        return out
    }

    fun encodeFrame(): ByteArray {
        val header = FrameHeader(MessageType.SEGMENT_COMPLETE, ProtocolConstants.SEGMENT_COMPLETE_LEN)
        val out = ByteArray(ProtocolConstants.HEADER_LEN + ProtocolConstants.SEGMENT_COMPLETE_LEN)
        header.encodeInto(out, 0)
        encode().copyInto(out, ProtocolConstants.HEADER_LEN)
        return out
    }

    companion object {
        fun decode(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size - offset): SegmentCompletePayload {
            if (length != ProtocolConstants.SEGMENT_COMPLETE_LEN) {
                throw ProtocolException.InvalidPayloadLength(ProtocolConstants.SEGMENT_COMPLETE_LEN, length)
            }
            val fileId =
                ((bytes[offset].toInt() and 0xFF) shl 24) or
                    ((bytes[offset + 1].toInt() and 0xFF) shl 16) or
                    ((bytes[offset + 2].toInt() and 0xFF) shl 8) or
                    (bytes[offset + 3].toInt() and 0xFF)
            val workerIndex = bytes[offset + 4]
            val sha256 = bytes.copyOfRange(offset + 5, offset + 37)
            return SegmentCompletePayload(fileId, workerIndex, sha256)
        }
    }
}

object ProtocolCodec {
    val json = Json { ignoreUnknownKeys = true }

    inline fun <reified T> encodeJson(value: T): ByteArray =
        json.encodeToString(value).encodeToByteArray()

    inline fun <reified T> decodeJson(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size - offset): T =
        json.decodeFromString(bytes.decodeToString(offset, offset + length))

    /**
     * Reads a complete frame into [payloadBuffer] using [DataInputStream.readFully]
     * to mitigate TLS 16 KB record fragmentation.
     */
    fun readFrame(input: DataInputStream, payloadBuffer: ByteArray): Pair<MessageType, Int> {
        val headerBytes = ByteArray(ProtocolConstants.HEADER_LEN)
        input.readFully(headerBytes)
        val header = FrameHeader.decode(headerBytes)
        if (header.payloadLength > payloadBuffer.size) {
            throw ProtocolException.PayloadTooLarge(header.payloadLength)
        }
        if (header.payloadLength > 0) {
            input.readFully(payloadBuffer, 0, header.payloadLength)
        }
        return header.messageType to header.payloadLength
    }

    fun writeFrame(
        output: OutputStream,
        messageType: MessageType,
        payload: ByteArray,
        length: Int = payload.size,
    ) {
        val header = FrameHeader(messageType, length)
        output.write(header.encode())
        if (length > 0) {
            output.write(payload, 0, length)
        }
        output.flush()
    }
}
