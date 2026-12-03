package com.lanxfer.storage

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.provider.MediaStore
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream

object StagingStorageManager {
    /**
     * Creates a pre-allocated staging file in [stagingDir] (e.g. `context.cacheDir`)
     * to bypass OEM Scoped Storage / FUSE random-write bottlenecks during parallel transfers.
     */
    fun createStagingFile(stagingDir: File, transferId: String, fileName: String, sizeBytes: Long): File {
        val safeName = FilePreAllocator.sanitizeRelativePath(fileName).replace('/', '_')
        val staged = File(stagingDir, "${transferId}_$safeName.part")
        FilePreAllocator.preAllocate(staged, sizeBytes)
        return staged
    }

    /**
     * Publishes [stagingFile] to [destFile] via `FileChannel.transferTo` and deletes [stagingFile].
     */
    fun publishStagedFileToFile(stagingFile: File, destFile: File) {
        destFile.parentFile?.mkdirs()
        FileInputStream(stagingFile).channel.use { src ->
            FileOutputStream(destFile).channel.use { dst ->
                val size = src.size()
                var pos = 0L
                while (pos < size) {
                    val transferred = src.transferTo(pos, size - pos, dst)
                    if (transferred <= 0L) break
                    pos += transferred
                }
            }
        }
        stagingFile.delete()
    }

    /**
     * Publishes [stagingFile] to `MediaStore.Downloads` using `IS_PENDING = 1` -> `FileChannel.transferTo`
     * -> `IS_PENDING = 0`, then deletes [stagingFile].
     */
    fun publishStagedFileToMediaStore(
        context: Context,
        stagingFile: File,
        displayName: String,
        mimeType: String = "application/octet-stream",
    ): Uri? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return null
        }
        val resolver = context.contentResolver
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, displayName)
            put(MediaStore.MediaColumns.MIME_TYPE, mimeType)
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return null
        try {
            resolver.openFileDescriptor(uri, "w")?.use { pfd ->
                FileInputStream(stagingFile).channel.use { src ->
                    FileOutputStream(pfd.fileDescriptor).channel.use { dst ->
                        val size = src.size()
                        var pos = 0L
                        while (pos < size) {
                            val transferred = src.transferTo(pos, size - pos, dst)
                            if (transferred <= 0L) break
                            pos += transferred
                        }
                    }
                }
            }
            val doneValues = ContentValues().apply {
                put(MediaStore.MediaColumns.IS_PENDING, 0)
            }
            resolver.update(uri, doneValues, null, null)
            stagingFile.delete()
            return uri
        } catch (e: Exception) {
            resolver.delete(uri, null, null)
            throw e
        }
    }
}
