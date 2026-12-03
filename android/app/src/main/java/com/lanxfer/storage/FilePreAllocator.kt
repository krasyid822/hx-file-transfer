package com.lanxfer.storage

import android.system.ErrnoException
import android.system.Os
import java.io.File
import java.io.RandomAccessFile

object FilePreAllocator {
    /**
     * Pre-allocates [sizeBytes] on disk for [file] using `Os.posix_fallocate`
     * on Android API 21+, falling back to `RandomAccessFile.setLength` on
     * unsupported filesystems or JVM unit tests.
     */
    fun preAllocate(file: File, sizeBytes: Long) {
        require(sizeBytes >= 0) { "sizeBytes must be non-negative: $sizeBytes" }
        file.parentFile?.mkdirs()
        RandomAccessFile(file, "rw").use { raf ->
            if (sizeBytes == 0L) {
                raf.setLength(0L)
                return
            }
            try {
                Os.posix_fallocate(raf.fd, 0L, sizeBytes)
            } catch (_: ErrnoException) {
                raf.setLength(sizeBytes)
            } catch (_: LinkageError) {
                raf.setLength(sizeBytes)
            } catch (_: RuntimeException) {
                raf.setLength(sizeBytes)
            }
        }
    }

    /**
     * Validates and normalizes a relative path from `TRANSFER_OFFER`,
     * rejecting directory traversal (`..`), absolute paths, and backslashes.
     */
    fun sanitizeRelativePath(relativePath: String): String {
        require(relativePath.isNotBlank()) { "relativePath must not be blank" }
        require(!relativePath.startsWith("/") && !relativePath.startsWith("\\")) {
            "Absolute paths are not allowed: $relativePath"
        }
        require(!relativePath.contains('\\')) {
            "Backslashes are not allowed in relativePath: $relativePath"
        }
        val segments = relativePath.split('/').filter { it.isNotEmpty() && it != "." }
        require(segments.isNotEmpty()) { "Invalid relativePath: $relativePath" }
        require(segments.none { it == ".." }) {
            "Path traversal is not allowed: $relativePath"
        }
        return segments.joinToString("/")
    }
}
