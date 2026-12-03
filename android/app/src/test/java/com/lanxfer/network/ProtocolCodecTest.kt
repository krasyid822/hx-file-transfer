package com.lanxfer.network

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream

class ProtocolCodecTest {

    @Test
    fun vectorA_helloHeader() {
        val expected = byteArrayOf(
            0x4C, 0x58, 0x46, 0x52, // "LXFR"
            0x01, // Version 1
            0x01, // HELLO
            0x00, 0x00, 0x00, 0x0C, // Length 12
        )
        val header = FrameHeader(MessageType.HELLO, 12)
        assertArrayEquals(expected, header.encode())

        val decoded = FrameHeader.decode(expected)
        assertEquals(header, decoded)
    }

    @Test
    fun vectorB_dataChunkFrame() {
        val expected = byteArrayOf(
            0x4C, 0x58, 0x46, 0x52, // Magic "LXFR"
            0x01, // Version 1
            0x06, // DATA_CHUNK
            0x00, 0x00, 0x00, 0x10, // Payload length: 16
            0x00, 0x00, 0x00, 0x01, // file_id: 1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, // byte_offset: 524288
            0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte(), // raw_data
        )

        val chunk = DataChunkPayload(
            fileId = 1,
            byteOffset = 524_288L,
            data = byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte()),
        )
        val frame = chunk.encodeFrame()
        assertArrayEquals(expected, frame)

        val decodedHeader = FrameHeader.decode(frame, 0)
        assertEquals(MessageType.DATA_CHUNK, decodedHeader.messageType)
        assertEquals(16, decodedHeader.payloadLength)

        val decodedChunk = DataChunkPayload.decodePayload(
            frame,
            ProtocolConstants.HEADER_LEN,
            decodedHeader.payloadLength,
        )
        assertEquals(1, decodedChunk.fileId)
        assertEquals(524_288L, decodedChunk.byteOffset)
        assertArrayEquals(chunk.data, decodedChunk.data)
    }

    @Test
    fun vectorC_segmentCompleteFrame() {
        val expected = ByteArray(47)
        val prefix = byteArrayOf(
            0x4C, 0x58, 0x46, 0x52, // Magic "LXFR"
            0x01, // Version 1
            0x07, // SEGMENT_COMPLETE
            0x00, 0x00, 0x00, 0x25, // Payload length: 37
            0x00, 0x00, 0x00, 0x01, // file_id: 1
            0x02, // worker_index: 2
        )
        prefix.copyInto(expected, 0)
        for (i in 15 until 47) {
            expected[i] = 0xAA.toByte()
        }

        val payload = SegmentCompletePayload(
            fileId = 1,
            workerIndex = 2,
            sha256 = ByteArray(32) { 0xAA.toByte() },
        )
        val frame = payload.encodeFrame()
        assertArrayEquals(expected, frame)

        val decodedHeader = FrameHeader.decode(frame, 0)
        assertEquals(MessageType.SEGMENT_COMPLETE, decodedHeader.messageType)
        assertEquals(37, decodedHeader.payloadLength)

        val decodedPayload = SegmentCompletePayload.decode(
            frame,
            ProtocolConstants.HEADER_LEN,
            decodedHeader.payloadLength,
        )
        assertEquals(1, decodedPayload.fileId)
        assertEquals(2.toByte(), decodedPayload.workerIndex)
        assertArrayEquals(payload.sha256, decodedPayload.sha256)
    }

    @Test
    fun workerAuthRoundTrip() {
        val auth = WorkerAuthPayload(
            sessionToken = ByteArray(32) { 0x11 },
            transferId = ByteArray(16) { 0x22 },
            workerIndex = 3,
        )
        val encoded = auth.encode()
        assertEquals(ProtocolConstants.WORKER_AUTH_LEN, encoded.size)
        val decoded = WorkerAuthPayload.decode(encoded)
        assertArrayEquals(auth.sessionToken, decoded.sessionToken)
        assertArrayEquals(auth.transferId, decoded.transferId)
        assertEquals(auth.workerIndex, decoded.workerIndex)
    }

    @Test
    fun jsonPayloadsRoundTrip() {
        val hello = HelloPayload(
            deviceId = "uuid-v4",
            deviceName = "Pixel-8-Android",
            maxStreams = 4,
            chunkSize = ProtocolConstants.DEFAULT_CHUNK_SIZE,
        )
        val encoded = ProtocolCodec.encodeJson(hello)
        val decoded = ProtocolCodec.decodeJson<HelloPayload>(encoded)
        assertEquals(hello, decoded)
    }

    @Test
    fun headerValidationErrors() {
        val badMagic = byteArrayOf(0x00, 0x58, 0x46, 0x52, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00)
        assertThrows(ProtocolException.InvalidMagic::class.java) {
            FrameHeader.decode(badMagic)
        }

        val badVersion = byteArrayOf(0x4C, 0x58, 0x46, 0x52, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00)
        assertThrows(ProtocolException.UnsupportedVersion::class.java) {
            FrameHeader.decode(badVersion)
        }

        val badType = byteArrayOf(0x4C, 0x58, 0x46, 0x52, 0x01, 0x99.toByte(), 0x00, 0x00, 0x00, 0x00)
        assertThrows(ProtocolException.UnknownMessageType::class.java) {
            FrameHeader.decode(badType)
        }

        val tooLarge = byteArrayOf(0x4C, 0x58, 0x46, 0x52, 0x01, 0x01, 0x00, 0x40, 0x00, 0x01)
        assertThrows(ProtocolException.PayloadTooLarge::class.java) {
            FrameHeader.decode(tooLarge)
        }
    }

    @Test
    fun streamReadWriteFrameRoundTrip() {
        val out = ByteArrayOutputStream()
        val payload = "hello-lxfr".encodeToByteArray()
        ProtocolCodec.writeFrame(out, MessageType.HELLO, payload)

        val input = DataInputStream(ByteArrayInputStream(out.toByteArray()))
        val buffer = ByteArray(1024)
        val (msgType, len) = ProtocolCodec.readFrame(input, buffer)
        assertEquals(MessageType.HELLO, msgType)
        assertEquals(payload.size, len)
        assertArrayEquals(payload, buffer.copyOfRange(0, len))
    }
}
