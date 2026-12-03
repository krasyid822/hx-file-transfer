package com.lanxfer.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder

/**
 * Foreground service keeping LANXfer alive during active high-speed transfers
 * with [ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC] and
 * [ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE], plus [WifiLockController].
 */
class TransferForegroundService : Service() {
    private lateinit var wifiLockController: WifiLockController

    override fun onCreate() {
        super.onCreate()
        wifiLockController = WifiLockController(this)
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                wifiLockController.release()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_UPDATE_PROGRESS -> {
                val fileName = intent.getStringExtra(EXTRA_FILE_NAME) ?: "Transferring"
                val progressPercent = intent.getIntExtra(EXTRA_PROGRESS_PERCENT, 0).coerceIn(0, 100)
                val speedMBps = intent.getDoubleExtra(EXTRA_SPEED_MBPS, 0.0)
                val notification = buildNotification(
                    title = fileName,
                    text = String.format("%d%% • %.1f MB/s", progressPercent, speedMBps),
                    progressPercent = progressPercent,
                )
                val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                nm.notify(NOTIFICATION_ID, notification)
            }
            else -> {
                val fileName = intent?.getStringExtra(EXTRA_FILE_NAME) ?: "LANXfer Active"
                wifiLockController.acquire()
                val notification = buildNotification(
                    title = fileName,
                    text = "Preparing high-speed LAN transfer...",
                    progressPercent = 0,
                )
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    startForeground(
                        NOTIFICATION_ID,
                        notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC or
                            ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE,
                    )
                } else {
                    startForeground(NOTIFICATION_ID, notification)
                }
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        wifiLockController.release()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun ensureNotificationChannel() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(
            CHANNEL_ID,
            "LAN File Transfers",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Shows progress for active high-speed LAN transfers"
        }
        nm.createNotificationChannel(channel)
    }

    private fun buildNotification(
        title: String,
        text: String,
        progressPercent: Int,
    ): Notification {
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_download)
            .setOngoing(true)
            .setProgress(100, progressPercent, progressPercent == 0)
            .build()
    }

    companion object {
        const val CHANNEL_ID = "lanxfer_transfer"
        const val NOTIFICATION_ID = 1001

        const val ACTION_START = "com.lanxfer.service.ACTION_START"
        const val ACTION_UPDATE_PROGRESS = "com.lanxfer.service.ACTION_UPDATE_PROGRESS"
        const val ACTION_STOP = "com.lanxfer.service.ACTION_STOP"

        const val EXTRA_FILE_NAME = "extra_file_name"
        const val EXTRA_PROGRESS_PERCENT = "extra_progress_percent"
        const val EXTRA_SPEED_MBPS = "extra_speed_mbps"

        fun startIntent(context: Context, fileName: String): Intent =
            Intent(context, TransferForegroundService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_FILE_NAME, fileName)
            }

        fun updateProgressIntent(
            context: Context,
            fileName: String,
            progressPercent: Int,
            speedMBps: Double,
        ): Intent =
            Intent(context, TransferForegroundService::class.java).apply {
                action = ACTION_UPDATE_PROGRESS
                putExtra(EXTRA_FILE_NAME, fileName)
                putExtra(EXTRA_PROGRESS_PERCENT, progressPercent)
                putExtra(EXTRA_SPEED_MBPS, speedMBps)
            }

        fun stopIntent(context: Context): Intent =
            Intent(context, TransferForegroundService::class.java).apply {
                action = ACTION_STOP
            }
    }
}
