package com.lanxfer.storage

import com.lanxfer.network.FileEntry
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class TarStreamCodecTest {
    @Test
    fun `shouldUseTarStream enforces count and average size thresholds`() {
        assertFalse(TarStreamCodec.shouldUseTarStream(List(10) { 1024L }))
        assertTrue(TarStreamCodec.shouldUseTarStream(List(11) { 1024L }))
        assertFalse(TarStreamCodec.shouldUseTarStream(List(12) { 2L * 1024L * 1024L }))
    }

    @Test
    fun `ustar roundtrip extracts multiple files and subdirectories`() {
        val outDir = Files.createTempDirectory("tar_out").toFile()
        try {
            val files = listOf(
                "alpha.txt" to "hello alpha".toByteArray(),
                "nested/dir/beta.bin" to ByteArray(1025) { 0xAB.toByte() },
                "empty.txt" to ByteArray(0),
            )

            val stream = mutableListOf<Byte>()
            for ((path, data) in files) {
                stream.addAll(TarStreamCodec.encodeUstarHeader(path, data.size.toLong()).toList())
                stream.addAll(data.toList())
                val rem = data.size % TarStreamCodec.TAR_BLOCK_SIZE
                if (rem != 0) {
                    repeat(TarStreamCodec.TAR_BLOCK_SIZE - rem) { stream.add(0) }
                }
            }
            repeat(2 * TarStreamCodec.TAR_BLOCK_SIZE) { stream.add(0) }

            val entries = files.mapIndexed { i, (p, d) ->
                FileEntry(fileId = i.toLong(), relativePath = p, size = d.size.toLong())
            }
            assertEquals(stream.size.toLong(), TarStreamCodec.calculateTarStreamSize(entries))

            val extractor = TarStreamExtractor(outDir)
            val bytes = stream.toByteArray()
            var pos = 0
            while (pos < bytes.size) {
                val len = minOf(137, bytes.size - pos)
                extractor.feed(bytes, pos, len)
                pos += len
            }
            val extracted = extractor.finish()
            assertEquals(3, extracted.size)

            for ((path, data) in files) {
                val actual = File(outDir, path).readBytes()
                assertArrayEquals(data, actual)
            }
        } finally {
            outDir.deleteRecursively()
        }
    }

    @Test
    fun `ustar extractor rejects path traversal`() {
        val outDir = Files.createTempDirectory("tar_traversal").toFile()
        try {
            val hdr = TarStreamCodec.encodeUstarHeader("../evil.txt", 4L)
            val extractor = TarStreamExtractor(outDir)
            assertThrows(IllegalArgumentException::class.java) {
                extractor.feed(hdr, 0, hdr.size)
            }
        } finally {
            outDir.deleteRecursively()
        }
    }
}
