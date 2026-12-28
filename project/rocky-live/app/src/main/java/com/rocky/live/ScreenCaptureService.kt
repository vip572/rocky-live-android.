package com.rocky.live

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.IBinder
import android.os.Handler
import android.os.Looper
import android.util.Log
import com.pedro.common.ConnectChecker
import com.pedro.common.StreamingStatsReport

/**
 * Foreground owner for the user-consented screen-to-stream pipeline.
 * The RootEncoder GL compositor combines screen capture and scene overlays,
 * then uses Android MediaCodec hardware encoding and RTMP transport.
 */
class ScreenCaptureService : Service(), ConnectChecker {
    companion object {
        const val EXTRA_RESULT_CODE = "projection_result_code"
        const val EXTRA_RESULT_DATA = "projection_result_data"
        const val EXTRA_SUBSCRIBER_COUNT = "subscriber_count"
        const val EXTRA_SUBSCRIBER_ALERT = "subscriber_alert"
        const val EXTRA_RTMP_ENDPOINT = "rtmp_endpoint"
        const val ACTION_STOP = "com.rocky.live.action.STOP_SCREEN_CAPTURE"
        const val ACTION_START_STREAM = "com.rocky.live.action.START_STREAM"
        const val ACTION_STOP_STREAM = "com.rocky.live.action.STOP_STREAM"
        const val ACTION_UPDATE_OVERLAYS = "com.rocky.live.action.UPDATE_OVERLAYS"
        const val ACTION_SUBSCRIBER_EVENT = "com.rocky.live.action.SUBSCRIBER_EVENT"
        const val EXTRA_SUBSCRIBER_EVENT_TEXT = "subscriber_event_text"
        const val ACTION_UPDATE_SCENE = "com.rocky.live.action.UPDATE_SCENE"
        const val ACTION_UPDATE_PRIVACY_SHIELD = "com.rocky.live.action.UPDATE_PRIVACY_SHIELD"
        const val EXTRA_PRIVACY_SHIELD_ENABLED = "privacy_shield_enabled"
        const val ACTION_UPDATE_BROWSER_SOURCE = "com.rocky.live.action.UPDATE_BROWSER_SOURCE"
        const val EXTRA_BROWSER_SNAPSHOT_PATH = "browser_snapshot_path"
        const val EXTRA_ACTIVE_SCENE = "active_scene"
        const val EXTRA_SCENE_BROWSER_ENABLED = "scene_browser_enabled"
        const val ACTION_STREAM_STATUS = "com.rocky.live.action.STREAM_STATUS"
        const val EXTRA_STREAM_STATUS = "stream_status"
        const val ACTION_CAPTURE_STATUS = "com.rocky.live.action.CAPTURE_STATUS"
        const val EXTRA_CAPTURE_STATUS = "capture_status"
        private const val CHANNEL_ID = "rocky_screen_capture"
        private const val NOTIFICATION_ID = 4102
    }

    private var projection: MediaProjection? = null
    private var pipeline: RockyStreamScenePipeline? = null
    private var pendingActiveScene: String? = null
    private var pendingSceneBrowserEnabled = false
    private val alertHandler = Handler(Looper.getMainLooper())
    private val hideSubscriberAlert = Runnable { pipeline?.hideSubscriberAlert() }
    private val streamTimeoutHandler = Handler(Looper.getMainLooper())
    private var streamConnectionPending = false
    private val streamConnectTimeout = Runnable {
        if (streamConnectionPending) {
            streamConnectionPending = false
            Log.e("RockyStream", "RTMP connection timed out")
            runCatching { pipeline?.stopStreaming() }
            publishStatus("FAILED")
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopPipeline()
                publishCaptureStatus("STOPPED")
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_UPDATE_OVERLAYS -> {
                val count = intent.getStringExtra(EXTRA_SUBSCRIBER_COUNT) ?: "0"
                val alert = intent.getStringExtra(EXTRA_SUBSCRIBER_ALERT) ?: "NEW SUBSCRIBER!"
                runCatching { pipeline?.updateSubscriberOverlays(count, alert) }
                    .onFailure { Log.e("RockyStream", "Unable to update subscriber overlays", it) }
                return START_NOT_STICKY
            }
            ACTION_SUBSCRIBER_EVENT -> {
                val eventText = intent.getStringExtra(EXTRA_SUBSCRIBER_EVENT_TEXT)
                    ?.filterNot { it.isISOControl() }?.trim()?.take(60)
                    .orEmpty()
                if (eventText.isNotEmpty()) {
                    alertHandler.removeCallbacks(hideSubscriberAlert)
                    runCatching { pipeline?.showSubscriberAlert(eventText) }
                        .onFailure { Log.e("RockyStream", "Unable to display subscriber alert", it) }
                    alertHandler.postDelayed(hideSubscriberAlert, 6_000L)
                }
                return START_NOT_STICKY
            }
            ACTION_UPDATE_BROWSER_SOURCE -> {
                val path = intent.getStringExtra(EXTRA_BROWSER_SNAPSHOT_PATH) ?: return START_NOT_STICKY
                val file = java.io.File(path)
                runCatching {
                    if (file.isFile && file.length() in 1..2_000_000) {
                        val bitmap = android.graphics.BitmapFactory.decodeFile(file.absolutePath)
                        if (bitmap != null) {
                            try {
                                pipeline?.updateBrowserSnapshot(bitmap)
                            } finally {
                                bitmap.recycle()
                            }
                        }
                    }
                }.onFailure { Log.e("RockyStream", "Unable to update browser source snapshot", it) }
                    .also { file.delete() }
                return START_NOT_STICKY
            }
            ACTION_UPDATE_PRIVACY_SHIELD -> {
                val enabled = intent.getBooleanExtra(EXTRA_PRIVACY_SHIELD_ENABLED, false)
                runCatching { pipeline?.setPrivacyShield(enabled) }
                    .onFailure { Log.e("RockyStream", "Unable to update outgoing privacy shield", it) }
                return START_NOT_STICKY
            }
            ACTION_UPDATE_SCENE -> {
                val sceneName = intent.getStringExtra(EXTRA_ACTIVE_SCENE)
                    ?.filterNot { it.isISOControl() }?.trim()?.take(40)
                    ?.takeIf { it.isNotEmpty() } ?: return START_NOT_STICKY
                pendingActiveScene = sceneName
                pendingSceneBrowserEnabled = intent.getBooleanExtra(EXTRA_SCENE_BROWSER_ENABLED, false)
                runCatching { pipeline?.updateActiveScene(sceneName, pendingSceneBrowserEnabled) }
                    .onFailure { Log.e("RockyStream", "Unable to switch active scene", it) }
                return START_NOT_STICKY
            }
            ACTION_STOP_STREAM -> {
                streamConnectionPending = false
                streamTimeoutHandler.removeCallbacks(streamConnectTimeout)
                val activePipeline = pipeline
                if (activePipeline == null) {
                    publishStatus("OFFLINE")
                    return START_NOT_STICKY
                }
                runCatching { activePipeline.stopStreaming() }
                    .onFailure {
                        Log.e("RockyStream", "Unable to stop RTMP stream", it)
                        publishStatus("FAILED")
                    }
                // The RTMP callback publishes OFFLINE after the transport disconnects.
                return START_NOT_STICKY
            }
            ACTION_START_STREAM -> {
                val endpoint = intent.getStringExtra(EXTRA_RTMP_ENDPOINT)?.trim()
                if (endpoint.isNullOrBlank()) {
                    publishStatus("FAILED")
                    return START_NOT_STICKY
                }
                val activePipeline = pipeline
                if (activePipeline == null) {
                    Log.w("RockyStream", "Stream start rejected: screen capture pipeline is not ready")
                    publishStatus("FAILED")
                    return START_NOT_STICKY
                }
                if (streamConnectionPending) {
                    publishStatus("CONNECTING")
                    return START_NOT_STICKY
                }
                return try {
                    // startRtmp validates the RTMP(S) URI and rejects an already active stream.
                    streamConnectionPending = true
                    activePipeline.startRtmp(endpoint)
                    streamTimeoutHandler.removeCallbacks(streamConnectTimeout)
                    streamTimeoutHandler.postDelayed(streamConnectTimeout, 45_000L)
                    publishStatus("CONNECTING")
                    START_NOT_STICKY
                } catch (error: Exception) {
                    streamConnectionPending = false
                    streamTimeoutHandler.removeCallbacks(streamConnectTimeout)
                    // Never include the endpoint in logs: it can contain a private stream key.
                    Log.e("RockyStream", "Unable to start stream pipeline: " + (error.message ?: "unknown error").take(160))
                    publishStatus("FAILED")
                    START_NOT_STICKY
                }
            }
        }
        if (pipeline != null) return START_NOT_STICKY

        val resultCode = intent?.getIntExtra(EXTRA_RESULT_CODE, 0) ?: 0
        @Suppress("DEPRECATION")
        val resultData = intent?.getParcelableExtra<Intent>(EXTRA_RESULT_DATA)
        if (resultCode != android.app.Activity.RESULT_OK || resultData == null) {
            stopSelf()
            return START_NOT_STICKY
        }

        createNotificationChannel()
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_menu_camera)
            .setContentTitle("ROCKY LIVE capture pipeline")
            .setContentText("Screen source and scene compositor are prepared.")
            .setOngoing(true)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        return try {
            val manager = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
            projection = manager.getMediaProjection(resultCode, resultData)
                ?: throw IllegalStateException("Screen capture permission was not granted")
            val scenePipeline = RockyStreamScenePipeline(this, this)
            val ready = scenePipeline.prepareScreen(
                projection!!,
                intent.getStringExtra(EXTRA_SUBSCRIBER_COUNT) ?: "0",
                intent.getStringExtra(EXTRA_SUBSCRIBER_ALERT) ?: "NEW SUBSCRIBER!"
            )
            if (!ready) throw IllegalStateException("Video/audio encoder preparation failed")
            pipeline = scenePipeline
            pendingActiveScene?.let { sceneName ->
                runCatching { scenePipeline.updateActiveScene(sceneName, pendingSceneBrowserEnabled) }
                    .onFailure { Log.e("RockyStream", "Unable to apply queued scene", it) }
            }
            publishCaptureStatus("READY")
            START_NOT_STICKY
        } catch (error: Exception) {
            Log.e("RockyStream", "Unable to prepare capture pipeline", error)
            publishCaptureStatus("FAILED")
            stopPipeline()
            stopSelf()
            START_NOT_STICKY
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Screen capture",
                NotificationManager.IMPORTANCE_LOW
            )
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun stopPipeline() {
        alertHandler.removeCallbacks(hideSubscriberAlert)
        streamConnectionPending = false
        streamTimeoutHandler.removeCallbacks(streamConnectTimeout)
        val activePipeline = pipeline
        pipeline = null
        pendingActiveScene = null
        pendingSceneBrowserEnabled = false
        runCatching { activePipeline?.stop() }
        val activeProjection = projection
        projection = null
        runCatching { activeProjection?.stop() }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun publishStatus(status: String) {
        sendBroadcast(Intent(ACTION_STREAM_STATUS).apply {
            setPackage(packageName)
            putExtra(EXTRA_STREAM_STATUS, status)
        })
    }

    private fun publishCaptureStatus(status: String) {
        sendBroadcast(Intent(ACTION_CAPTURE_STATUS).apply {
            setPackage(packageName)
            putExtra(EXTRA_CAPTURE_STATUS, status)
        })
    }

    override fun onConnectionStarted(url: String) {
        Log.i("RockyStream", "RTMP connection started")
        publishStatus("CONNECTING")
    }

    override fun onConnectionSuccess() {
        streamConnectionPending = false
        streamTimeoutHandler.removeCallbacks(streamConnectTimeout)
        Log.i("RockyStream", "RTMP connection established")
        publishStatus("LIVE")
    }

    override fun onNewBitrate(bitrate: Long) {
        // Keep callbacks lightweight on low-memory devices.
    }

    override fun onConnectionFailed(reason: String) {
        streamConnectionPending = false
        streamTimeoutHandler.removeCallbacks(streamConnectTimeout)
        Log.e("RockyStream", "RTMP connection failed: " + reason.take(180))
        publishStatus("FAILED")
    }

    override fun onDisconnect() {
        streamConnectionPending = false
        streamTimeoutHandler.removeCallbacks(streamConnectTimeout)
        Log.i("RockyStream", "RTMP disconnected")
        publishStatus("OFFLINE")
    }

    override fun onAuthError() {
        streamConnectionPending = false
        streamTimeoutHandler.removeCallbacks(streamConnectTimeout)
        Log.e("RockyStream", "RTMP authentication failed")
        publishStatus("FAILED")
    }

    override fun onAuthSuccess() {
        Log.i("RockyStream", "RTMP authentication accepted")
    }

    override fun onStreamingStats(report: StreamingStatsReport) {
        // Stats will be surfaced in Studio once the stream controls are wired.
    }

    override fun onDestroy() {
        stopPipeline()
        super.onDestroy()
    }
}
