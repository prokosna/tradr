package com.tradr.plugin

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import android.webkit.MimeTypeMap
import android.webkit.WebView
import androidx.activity.result.ActivityResult
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import app.tauri.Logger
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Channel
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.io.File
import org.json.JSONArray
import org.json.JSONObject

private const val TAG = "TradrPlugin"
// Only affects when logcat shows the push; Rust never blocks waiting for it.
private const val CHANNEL_PUSH_DELAY_MS = 1500L

@InvokeArg
class GreetArgs {
    var value: Int = 0
}

@InvokeArg
class OpenChannelArgs {
    var nonce: Int = 0
    var channel: Channel? = null
}

@InvokeArg
class InitShareChannelArgs {
    var channel: Channel? = null
}

@InvokeArg
class ReceivedFileArgs {
    var path: String = ""
}

// WI-M0-005 proves both ADR-0001 call directions with Rust; WI-M2-002 adds
// file caching and FD interop for shared and picked files.
@TauriPlugin
class TradrPlugin(private val activity: Activity) : Plugin(activity) {

    init {
        startReceiveService()
    }

    // The service can stop while the process survives, and init runs once per
    // process, so every return to the foreground starts it again.
    override fun onResume() {
        super.onResume()
        startReceiveService()
        // An activity created anew for a share gets no onNewIntent.
        forwardPendingShares()
    }

    // Allowed only with the Activity in the foreground; repeating it on a running
    // service just re-posts its notification.
    private fun startReceiveService() {
        try {
            ContextCompat.startForegroundService(activity, Intent(activity, ReceiveService::class.java))
        } catch (e: Exception) {
            Logger.error("TradrPlugin: could not start the receive service", e)
            ReceiveService.recordFailure("startForegroundService", e)
        }
    }

    @Command
    fun receiveServiceStatus(invoke: Invoke) {
        val result = JSObject()
        result.put("running", ReceiveService.running)
        result.put("error", ReceiveService.lastError ?: JSONObject.NULL)
        invoke.resolve(result)
    }

    override fun load(webView: WebView) {
        super.load(webView)
        sweepSharedIncomingCache()
    }

    // Cleans cached incoming files from previous process executions without removing cold-start copies.
    private fun sweepSharedIncomingCache() {
        Thread {
            try {
                val processStartTimeMs = System.currentTimeMillis() - (SystemClock.elapsedRealtime() - Process.getStartElapsedRealtime())
                val sharedIncomingDir = File(activity.cacheDir, "shared_incoming")
                if (!sharedIncomingDir.exists() || !sharedIncomingDir.isDirectory) {
                    return@Thread
                }
                val children = sharedIncomingDir.listFiles() ?: return@Thread
                for (child in children) {
                    if (child.lastModified() < processStartTimeMs) {
                        try {
                            if (!child.deleteRecursively()) {
                                Log.w(TAG, "Failed deleting cached incoming directory: ${child.absolutePath}")
                            }
                        } catch (e: Exception) {
                            Log.w(TAG, "Exception deleting cached incoming directory: ${child.absolutePath}", e)
                        }
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed sweeping shared incoming cache", e)
            }
        }.start()
    }

    // Holds the channel Rust opens once at startup so shared files can be forwarded.
    private var shareChannel: Channel? = null
    private val credentialSignIn = CredentialSignIn(activity)

    // Launches the platform document picker to stage selected files in application cache.
    @Command
    fun pickFilesToSend(invoke: Invoke) {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
        }
        startActivityForResult(invoke, intent, "onPickFilesToSendResult")
    }

    // Resolves document picker results as staged cache files or detached descriptors.
    @ActivityCallback
    fun onPickFilesToSendResult(invoke: Invoke, result: ActivityResult) {
        val filesArray = JSONArray()
        if (result.resultCode == Activity.RESULT_OK) {
            val uris = mutableListOf<Uri>()
            val clipData = result.data?.clipData
            if (clipData != null) {
                for (i in 0 until clipData.itemCount) {
                    val itemUri = clipData.getItemAt(i).uri
                    if (itemUri != null) {
                        uris.add(itemUri)
                    }
                }
            } else {
                val dataUri = result.data?.data
                if (dataUri != null) {
                    uris.add(dataUri)
                }
            }
            for (uri in uris) {
                val entry = ShareIntentProcessor.processUri(
                    activity,
                    activity.contentResolver,
                    activity.cacheDir,
                    uri
                )
                if (entry != null) {
                    filesArray.put(entry.toJson())
                }
            }
        }
        val response = JSObject()
        response.put("files", filesArray)
        invoke.resolve(response)
    }

    // Direction 1, Rust calls into Kotlin: the transform and the device model both
    // only exist on this side, so Rust's printed line proves this method ran.
    @Command
    fun greet(invoke: Invoke) {
        val args = invoke.parseArgs(GreetArgs::class.java)
        val response = JSObject()
        response.put("value", args.value * 2 + 1)
        response.put("deviceModel", Build.MODEL)
        invoke.resolve(response)
    }

    @Command
    fun deviceName(invoke: Invoke) {
        val name = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N_MR1) {
            val deviceSetting = Settings.Global.getString(activity.contentResolver, Settings.Global.DEVICE_NAME)
            if (deviceSetting.isNullOrBlank()) {
                Build.MODEL
            } else {
                deviceSetting
            }
        } else {
            Build.MODEL
        }
        val response = JSObject()
        response.put("name", name)
        invoke.resolve(response)
    }

    @Command
    fun signIn(invoke: Invoke) {
        credentialSignIn.signIn(invoke)
    }

    @Command
    fun silentSignIn(invoke: Invoke) {
        credentialSignIn.signInSilently(invoke)
    }

    // Direction 2, Kotlin initiates a call into Rust: acknowledge immediately, then
    // push the transformed nonce later, off this call's stack, through the channel
    // Rust handed us as an argument.
    @Command
    fun openChannel(invoke: Invoke) {
        val args = invoke.parseArgs(OpenChannelArgs::class.java)
        val channel = args.channel
        invoke.resolve()
        if (channel != null) {
            Handler(Looper.getMainLooper()).postDelayed({
                val push = JSObject()
                push.put("value", args.nonce + 1000)
                channel.send(push)
            }, CHANNEL_PUSH_DELAY_MS)
        }
    }

    // Rust calls this once at startup to register the channel shared files arrive on.
    @Command
    fun initShareChannel(invoke: Invoke) {
        val args = invoke.parseArgs(InitShareChannelArgs::class.java)
        shareChannel = args.channel
        invoke.resolve()
        forwardPendingShares()
    }

    // ShareTargetActivity leaves the files and brings this activity to the front.
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        forwardPendingShares()
    }

    private fun forwardPendingShares() {
        val channel = shareChannel ?: return
        for (files in PendingShares.drain()) {
            val filesArray = JSONArray()
            for (file in files) {
                filesArray.put(file.toJson())
            }
            val payload = JSObject()
            payload.put("files", filesArray)
            channel.send(payload)
        }
    }

    private fun fileUriAndType(path: String): Pair<Uri, String> {
        val file = File(path)
        val uri = FileProvider.getUriForFile(activity, "${activity.packageName}.tradr.files", file)
        val ext = file.extension.lowercase()
        val mimeType = if (ext.isNotEmpty()) {
            MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "*/*"
        } else {
            "*/*"
        }
        return Pair(uri, mimeType)
    }

    @Command
    fun openReceivedFile(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(ReceivedFileArgs::class.java)
            val (uri, mimeType) = fileUriAndType(args.path)
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, mimeType)
                flags = Intent.FLAG_GRANT_READ_URI_PERMISSION
            }
            activity.startActivity(intent)
            invoke.resolve()
        } catch (e: ActivityNotFoundException) {
            invoke.reject("No app on this device can open this file.")
        } catch (e: IllegalArgumentException) {
            invoke.reject(e.message ?: e.toString())
        } catch (e: Exception) {
            invoke.reject(e.message ?: e.toString())
        }
    }

    @Command
    fun shareReceivedFile(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(ReceivedFileArgs::class.java)
            val (uri, mimeType) = fileUriAndType(args.path)
            val shareIntent = Intent(Intent.ACTION_SEND).apply {
                type = mimeType
                putExtra(Intent.EXTRA_STREAM, uri)
                flags = Intent.FLAG_GRANT_READ_URI_PERMISSION
                clipData = ClipData.newRawUri(null, uri)
            }
            activity.startActivity(Intent.createChooser(shareIntent, null))
            invoke.resolve()
        } catch (e: ActivityNotFoundException) {
            invoke.reject("No app on this device can open this file.")
        } catch (e: IllegalArgumentException) {
            invoke.reject(e.message ?: e.toString())
        } catch (e: Exception) {
            invoke.reject(e.message ?: e.toString())
        }
    }
}
