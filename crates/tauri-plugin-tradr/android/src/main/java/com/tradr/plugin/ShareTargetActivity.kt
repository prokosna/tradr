package com.tradr.plugin

import android.app.Activity
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.util.Log
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import org.json.JSONObject

private const val TAG = "ShareTargetActivity"
// Room left on the device when a stream of unknown length is being copied.
private const val MIN_FREE_BYTES = 256L * 1024 * 1024
private const val COPY_BUFFER_BYTES = 1024 * 1024

data class SharedFileEntry(
    val name: String,
    val size: Long,
    val cachePath: String?,
    val fd: Int?
) {
    fun toJson(): JSONObject {
        val obj = JSONObject()
        obj.put("name", name)
        obj.put("size", size)
        if (cachePath != null) {
            obj.put("cachePath", cachePath)
        } else {
            obj.put("cachePath", JSONObject.NULL)
        }
        if (fd != null) {
            obj.put("fd", fd)
        } else {
            obj.put("fd", JSONObject.NULL)
        }
        return obj
    }
}

// Shares waiting for the plugin, handed over in memory. MainActivity is exported, so any app can
// start it with any extras: an intent there carries nothing this app acts on.
object PendingShares {
    private val waiting = mutableListOf<List<SharedFileEntry>>()

    @Synchronized
    fun add(files: List<SharedFileEntry>) {
        waiting.add(files)
    }

    @Synchronized
    fun drain(): List<List<SharedFileEntry>> {
        val taken = waiting.toList()
        waiting.clear()
        return taken
    }
}

object ShareIntentProcessor {
    // This app can open its own files and every file:// path it may read, so a URI naming either
    // would let another app borrow that access. Only another app's provider is read.
    private fun isAnotherAppsContent(context: Context, uri: Uri): Boolean {
        if (uri.scheme != ContentResolver.SCHEME_CONTENT) {
            return false
        }
        val authority = uri.authority?.substringAfterLast('@') ?: return false
        return authority != context.packageName && !authority.startsWith("${context.packageName}.")
    }

    fun processIntent(
        context: Context,
        contentResolver: ContentResolver,
        cacheDir: File,
        intent: Intent
    ): List<SharedFileEntry> {
        val uris = extractStreamUris(intent)
        val results = mutableListOf<SharedFileEntry>()
        for (uri in uris) {
            val entry = processUri(context, contentResolver, cacheDir, uri)
            if (entry != null) {
                results.add(entry)
            }
        }
        return results
    }

    fun extractStreamUris(intent: Intent): List<Uri> {
        val result = mutableListOf<Uri>()
        when (intent.action) {
            Intent.ACTION_SEND -> {
                val uri: Uri? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(Intent.EXTRA_STREAM)
                }
                if (uri != null) {
                    result.add(uri)
                } else if (intent.clipData != null && intent.clipData!!.itemCount > 0) {
                    val clipUri = intent.clipData!!.getItemAt(0).uri
                    if (clipUri != null) {
                        result.add(clipUri)
                    }
                }
            }
            Intent.ACTION_SEND_MULTIPLE -> {
                val uris: ArrayList<Uri>? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM)
                }
                if (uris != null) {
                    result.addAll(uris)
                } else if (intent.clipData != null) {
                    val count = intent.clipData!!.itemCount
                    for (i in 0 until count) {
                        val clipUri = intent.clipData!!.getItemAt(i).uri
                        if (clipUri != null) {
                            result.add(clipUri)
                        }
                    }
                }
            }
        }
        return result
    }

    fun resolveDisplayName(contentResolver: ContentResolver, uri: Uri): String {
        if (uri.scheme == ContentResolver.SCHEME_CONTENT) {
            val projection = arrayOf(OpenableColumns.DISPLAY_NAME)
            try {
                contentResolver.query(uri, projection, null, null, null)?.use { cursor ->
                    val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (nameIndex != -1 && cursor.moveToFirst() && !cursor.isNull(nameIndex)) {
                        val name = cursor.getString(nameIndex)
                        if (!name.isNullOrEmpty()) {
                            return name
                        }
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed querying display name", e)
            }
        }
        return uri.lastPathSegment ?: "shared_file"
    }

    fun resolveFileSize(contentResolver: ContentResolver, uri: Uri): Long {
        if (uri.scheme == ContentResolver.SCHEME_CONTENT) {
            val projection = arrayOf(OpenableColumns.SIZE)
            try {
                contentResolver.query(uri, projection, null, null, null)?.use { cursor ->
                    val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (sizeIndex != -1 && cursor.moveToFirst() && !cursor.isNull(sizeIndex)) {
                        val size = cursor.getLong(sizeIndex)
                        if (size >= 0) {
                            return size
                        }
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed querying size", e)
            }
        }
        try {
            contentResolver.openFileDescriptor(uri, "r")?.use { pfd ->
                val statSize = pfd.statSize
                if (statSize >= 0) {
                    return statSize
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed inspecting statSize", e)
        }
        return -1L
    }

    fun copyToCache(
        contentResolver: ContentResolver,
        cacheDir: File,
        uri: Uri,
        filename: String
    ): SharedFileEntry? {
        val uniqueDir = File(File(cacheDir, "shared_incoming"), java.util.UUID.randomUUID().toString()).apply { mkdirs() }
        val replaced = filename.replace('/', '_').replace('\u0000', '_')
        val cleanName = if (replaced.isEmpty() || replaced == "." || replaced == "..") "shared_file" else replaced
        val destination = File(uniqueDir, cleanName)
        return try {
            contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(destination).use { output ->
                    val buffer = ByteArray(COPY_BUFFER_BYTES)
                    while (true) {
                        val read = input.read(buffer)
                        if (read < 0) break
                        if (uniqueDir.usableSpace < MIN_FREE_BYTES) {
                            throw IOException("not enough free space for a shared file")
                        }
                        output.write(buffer, 0, read)
                    }
                }
            } ?: return null
            SharedFileEntry(
                name = filename,
                size = destination.length(),
                cachePath = destination.absolutePath,
                fd = null
            )
        } catch (e: Exception) {
            Log.e(TAG, "Failed copying stream to cache", e)
            if (!uniqueDir.deleteRecursively()) {
                Log.w(TAG, "Failed deleting an incomplete shared copy")
            }
            null
        }
    }

    fun processUri(
        context: Context,
        contentResolver: ContentResolver,
        cacheDir: File,
        uri: Uri
    ): SharedFileEntry? {
        if (!isAnotherAppsContent(context, uri)) {
            Log.w(TAG, "Refused a shared URI that is not another app's content")
            return null
        }
        val filename = resolveDisplayName(contentResolver, uri)
        val size = resolveFileSize(contentResolver, uri)
        val pfd = try {
            contentResolver.openFileDescriptor(uri, "r")
        } catch (e: Exception) {
            Log.w(TAG, "Failed opening ParcelFileDescriptor", e)
            null
        }
        if (pfd != null) {
            var detached = false
            try {
                val statSize = pfd.statSize
                if (statSize >= 0) {
                    val rawFd = pfd.detachFd()
                    detached = true
                    val finalSize = if (size >= 0) size else statSize
                    return SharedFileEntry(
                        name = filename,
                        size = finalSize,
                        cachePath = null,
                        fd = rawFd
                    )
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed inspecting statSize", e)
            } finally {
                // Pipes cannot seek to offsets, so unseekable descriptors are closed before falling back to cache.
                if (!detached) {
                    try {
                        pfd.close()
                    } catch (e: Exception) {
                        Log.w(TAG, "Failed closing ParcelFileDescriptor", e)
                    }
                }
            }
        }
        return copyToCache(contentResolver, cacheDir, uri, filename)
    }
}

class ShareTargetActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleIncomingIntent(intent)
        finish()
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) {
            return
        }

        val sharedFiles = ShareIntentProcessor.processIntent(
            this,
            contentResolver,
            cacheDir,
            intent
        )

        if (sharedFiles.isNotEmpty()) {
            PendingShares.add(sharedFiles)
        }
        openMainActivity()
    }

    private fun openMainActivity() {
        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)?.apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        if (launchIntent == null) {
            Log.e(TAG, "No main activity to open")
            return
        }
        startActivity(launchIntent)
    }
}
