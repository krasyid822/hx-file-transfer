package com.lanxfer.storage

import com.lanxfer.network.FileEntry
import java.io.File
import java.io.FileOutputStream

object TarStreamCodec {
    const val TAR_BLOCK_SIZE = 512
    const val SMALL_FILES_TAR_COUNT_THRESHOLD = 10
    const val SMALL_FILES_TAR_AVG_BYTES = 1024L * 1024L

    fun shouldUseTarStream(fileSizes: List<Long>): Boolean {
        if (fileSizes.size <= SMALL_FILES_TAR_COUNT_THRESHOLD) return false
        val total = fileSizes.sum()
        return (total / fileSizes.size) < SMALL_FILES_TAR_AVG_BYTES
    }

    fun calculateTarStreamSize(files: List<FileEntry>): Long {
        var total = 0L
        for (f in files) {
            total += TAR_BLOCK_SIZE
            val rem = f.size % TAR_BLOCK_SIZE
            total += if (rem == 0L) f.size else f.size + (TAR_BLOCK_SIZE - rem)
        }
        return total + (2L * TAR_BLOCK_SIZE)
    }

    fun encodeUstarHeader(relativePath: String, size: Long): ByteArray {
        val cleanPath = relativePath.replace('\\', '/')
        require(cleanPath.isNotEmpty() && !cleanPath.startsWith('/')) {
            "Invalid USTAR relativePath: $relativePath"
        }

        val (prefix, name) = splitUstarPath(cleanPath)
        val header = ByteArray(TAR_BLOCK_SIZE)

        name.toByteArray(Charsets.UTF_8).copyInto(header, 0)
        writeOctal(header, 100, 8, 0x1A4L, 7) // 0644
        writeOctal(header, 108, 8, 0L, 7)
        writeOctal(header, 116, 8, 0L, 7)
        writeOctal(header, 124, 12, size, 11)
        writeOctal(header, 136, 12, 0L, 11)

        for (i in 148 until 156) {
            header[i] = ' '.code.toByte()
        }
        header[156] = '0'.code.toByte()
        "ustar\u0000".toByteArray(Charsets.US_ASCII).copyInto(header, 257)
        "00".toByteArray(Charsets.US_ASCII).copyInto(header, 263)

        if (prefix.isNotEmpty()) {
            prefix.toByteArray(Charsets.UTF_8).copyInto(header, 345)
        }

        var checksum = 0
        for (b in header) {
            checksum += (b.toInt() and 0xFF)
        }
        val chkStr = "%06o\u0000 ".format(checksum)
        chkStr.toByteArray(Charsets.US_ASCII).copyInto(header, 148)
        return header
    }

    private fun splitUstarPath(path: String): Pair<String, String> {
        val bytes = path.toByteArray(Charsets.UTF_8)
        if (bytes.size <= 100) return "" to path

        var idx = path.indexOf('/')
        while (idx >= 0) {
            val prefix = path.substring(0, idx)
            val name = path.substring(idx + 1)
            if (prefix.isNotEmpty() &&
                prefix.toByteArray(Charsets.UTF_8).size <= 155 &&
                name.isNotEmpty() &&
                name.toByteArray(Charsets.UTF_8).size <= 100
            ) {
                return prefix to name
            }
            idx = path.indexOf('/', idx + 1)
        }
        throw IllegalArgumentException("Path too long for USTAR header: $path")
    }

    private fun writeOctal(dest: ByteArray, offset: Int, fieldLen: Int, value: Long, digits: Int) {
        val str = value.toString(8).padStart(digits, '0') + "\u0000"
        val bytes = str.toByteArray(Charsets.US_ASCII)
        bytes.copyInto(dest, offset, 0, minOf(bytes.size, fieldLen))
    }
}

class TarStreamExtractor(private val outputDir: File) {
    private enum class State {
        READING_HEADER,
        READING_FILE,
        SKIPPING_PADDING,
        DONE,
    }

    private val headerBuf = ByteArray(TarStreamCodec.TAR_BLOCK_SIZE)
    private var headerFilled = 0
    private var zeroBlocks = 0
    private var state = State.READING_HEADER
    private var currentFileOut: FileOutputStream? = null
    private var remainingFileBytes = 0L
    private var paddingBytes = 0
    private val extractedFiles = mutableListOf<File>()

    fun feed(data: ByteArray, offset: Int = 0, length: Int = data.size) {
        var pos = offset
        val end = offset + length
        while (pos < end) {
            when (state) {
                State.DONE -> break
                State.READING_HEADER -> {
                    val needed = TarStreamCodec.TAR_BLOCK_SIZE - headerFilled
                    val take = minOf(needed, end - pos)
                    data.copyInto(headerBuf, headerFilled, pos, pos + take)
                    headerFilled += take
                    pos += take
                    if (headerFilled == TarStreamCodec.TAR_BLOCK_SIZE) {
                        headerFilled = 0
                        if (headerBuf.all { it == 0.toByte() }) {
                            zeroBlocks++
                            if (zeroBlocks >= 2) {
                                state = State.DONE
                            }
                            continue
                        }
                        zeroBlocks = 0
                        processHeader()
                    }
                }
                State.READING_FILE -> {
                    val take = minOf(remainingFileBytes, (end - pos).toLong()).toInt()
                    if (take > 0) {
                        currentFileOut?.write(data, pos, take)
                        remainingFileBytes -= take
                        pos += take
                    }
                    if (remainingFileBytes == 0L) {
                        currentFileOut?.flush()
                        currentFileOut?.close()
                        currentFileOut = null
                        state = if (paddingBytes > 0) State.SKIPPING_PADDING else State.READING_HEADER
                    }
                }
                State.SKIPPING_PADDING -> {
                    val take = minOf(paddingBytes, end - pos)
                    paddingBytes -= take
                    pos += take
                    if (paddingBytes == 0) {
                        state = State.READING_HEADER
                    }
                }
            }
        }
    }

    private fun processHeader() {
        val expectedChk = parseOctal(headerBuf, 148, 8).toInt()
        var actualChk = 0
        for (i in headerBuf.indices) {
            actualChk += if (i in 148 until 156) ' '.code else (headerBuf[i].toInt() and 0xFF)
        }
        require(expectedChk == actualChk) {
            "Invalid USTAR checksum: expected $expectedChk, got $actualChk"
        }

        val name = extractCstr(headerBuf, 0, 100)
        val prefix = extractCstr(headerBuf, 345, 155)
        val fullRel = if (prefix.isEmpty()) name else "$prefix/$name"
        val size = parseOctal(headerBuf, 124, 12)
        val typeflag = headerBuf[156].toInt().toChar()

        val safeRel = FilePreAllocator.sanitizeRelativePath(fullRel)
        val destFile = File(outputDir, safeRel)

        if (typeflag == '5') {
            destFile.mkdirs()
            state = State.READING_HEADER
            return
        }

        destFile.parentFile?.mkdirs()
        extractedFiles.add(destFile)

        val rem = (size % TarStreamCodec.TAR_BLOCK_SIZE).toInt()
        paddingBytes = if (rem == 0) 0 else TarStreamCodec.TAR_BLOCK_SIZE - rem

        if (size == 0L) {
            FileOutputStream(destFile).use { }
            state = State.READING_HEADER
        } else {
            currentFileOut = FileOutputStream(destFile)
            remainingFileBytes = size
            state = State.READING_FILE
        }
    }

    fun finish(): List<File> {
        currentFileOut?.close()
        currentFileOut = null
        check(state == State.DONE || state == State.READING_HEADER) {
            "Incomplete USTAR stream"
        }
        return extractedFiles.toList()
    }

    private fun extractCstr(buf: ByteArray, offset: Int, maxLen: Int): String {
        var len = 0
        while (len < maxLen && buf[offset + len] != 0.toByte()) {
            len++
        }
        return String(buf, offset, len, Charsets.UTF_8)
    }

    private fun parseOctal(buf: ByteArray, offset: Int, len: Int): Long {
        val raw = String(buf, offset, len, Charsets.US_ASCII).trim('\u0000', ' ')
        return if (raw.isEmpty()) 0L else raw.toLong(8)
    }
}
