package com.tradr.plugin

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import app.tauri.Logger

class ReceiveService : Service() {

    companion object {
        const val ACTION_STOP = "com.tradr.plugin.ACTION_STOP_RECEIVING"
        private const val NOTIFICATION_ID = 1000
        private const val CHANNEL_ID = "tradr_receive_ready"

        // Read by the Settings screen, so a service that never started is visible there.
        @Volatile
        var running: Boolean = false
            private set

        @Volatile
        var lastError: String? = null

        fun recordFailure(stage: String, e: Exception) {
            running = false
            lastError = "$stage: ${e.javaClass.simpleName}: ${e.message ?: "no message"}"
        }
    }

    private var multicastLock: WifiManager.MulticastLock? = null

    override fun onCreate() {
        super.onCreate()
        multicastLock = (applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager)
            ?.createMulticastLock("tradr-receive")
            ?.apply {
                setReferenceCounted(false)
            }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            releaseMulticastLock()
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf()
            // Killing the process ensures peers cannot reach the listener after stopping.
            android.os.Process.killProcess(android.os.Process.myPid())
            // Restarting without the Rust listener would show a misleading notification.
            return START_NOT_STICKY
        }

        createNotificationChannel()

        val iconRes = if (applicationInfo.icon != 0) {
            applicationInfo.icon
        } else {
            android.R.drawable.ic_menu_share
        }

        val stopIntent = Intent(this, ReceiveService::class.java).apply {
            action = ACTION_STOP
        }
        val pendingIntentFlags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val stopPendingIntent = PendingIntent.getService(this, 0, stopIntent, pendingIntentFlags)

        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setOngoing(true)
            .setSmallIcon(iconRes)
            .setContentTitle("Tradr")
            .setContentText(getString(R.string.tradr_receive_ready))
            .addAction(0, getString(R.string.tradr_receive_stop), stopPendingIntent)
            .build()

        val foregroundServiceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
        } else {
            0
        }
        try {
            ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, foregroundServiceType)
        } catch (e: Exception) {
            Logger.error("ReceiveService: startForeground was refused", e)
            recordFailure("startForeground", e)
            stopSelf()
            return START_NOT_STICKY
        }
        running = true
        lastError = null

        val lock = multicastLock
        if (lock != null && !lock.isHeld) {
            // Wi-Fi drivers drop multicast packets while the screen is off unless locked.
            lock.acquire()
        }

        // Restarting without the Rust listener would show a misleading notification.
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        running = false
        releaseMulticastLock()
        super.onDestroy()
    }

    private fun releaseMulticastLock() {
        val lock = multicastLock
        if (lock != null && lock.isHeld) {
            lock.release()
        }
    }

    // Runs every time: creating an existing channel only renames it to the current language.
    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            if (notificationManager != null) {
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    getString(R.string.tradr_receive_ready),
                    NotificationManager.IMPORTANCE_LOW
                )
                notificationManager.createNotificationChannel(channel)
            }
        }
    }
}
