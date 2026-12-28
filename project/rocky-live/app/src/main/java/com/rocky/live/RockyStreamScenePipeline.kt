package com.rocky.live

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.net.Uri
import android.media.projection.MediaProjection
import com.pedro.common.ConnectChecker
import com.pedro.encoder.input.gl.render.filters.`object`.ImageFilterRender
import com.pedro.encoder.input.gl.render.filters.`object`.TextFilterRender
import com.pedro.encoder.input.sources.audio.MicrophoneSource
import com.pedro.encoder.input.sources.video.NoVideoSource
import com.pedro.encoder.input.sources.video.ScreenSource
import com.pedro.library.generic.GenericStream

/**
 * Scene-to-stream pipeline. ScreenSource is the base layer; text and optional
 * browser bitmap filters are composited by GL before H.264 encoding and RTMP.
 */
class RockyStreamScenePipeline(
    context: Context,
    private val connectChecker: ConnectChecker
) {
    private val appContext = context.applicationContext
    private val stream = GenericStream(appContext, connectChecker, NoVideoSource(), MicrophoneSource())
    private var subscriberCountFilter: TextFilterRender? = null
    private var subscriberAlertFilter: TextFilterRender? = null
    private var browserFilter: ImageFilterRender? = null
    private var browserSourceEnabled = true
    private var activeSceneFilter: TextFilterRender? = null
    private var privacyShieldFilter: ImageFilterRender? = null
    private var privacyShieldBitmap: Bitmap? = null
    private var lastSubscriberCount = "0"
    private var lastSubscriberAlert = "NEW SUBSCRIBER!"
    private var currentSceneName = "Gameplay"
    private var prepared = false

    fun prepareScreen(projection: MediaProjection, subscriberCount: String, subscriberAlert: String): Boolean {
        if (prepared) return true
        if (!stream.prepareVideo(1280, 720, 1_500_000, fps = 30, iFrameInterval = 2)) return false
        if (!stream.prepareAudio(44_100, false, 64_000, echoCanceler = false, noiseSuppressor = true)) return false
        lastSubscriberCount = subscriberCount.filter(Char::isDigit).take(9)
        lastSubscriberAlert = subscriberAlert.filterNot { it.isISOControl() }.take(60)
        stream.changeVideoSource(ScreenSource(appContext, projection))

        // The configured alert is a template, not a permanent banner.
        subscriberAlertFilter = TextFilterRender().apply {
            setText(" ", 28f, Color.WHITE, Color.TRANSPARENT)
            setScale(0.55f, 0.12f)
            setPosition(0f, 0.78f)
        }
        subscriberCountFilter = TextFilterRender().apply {
            setText("SUBS  " + subscriberCount.take(9), 24f, Color.WHITE, Color.TRANSPARENT)
            setScale(0.38f, 0.10f)
            setPosition(0.56f, -0.78f)
        }
        stream.getGlInterface().addFilter(subscriberAlertFilter!!)
        stream.getGlInterface().addFilter(subscriberCountFilter!!)
        activeSceneFilter = TextFilterRender().apply {
            setText("SCENE  GAMEPLAY", 20f, Color.WHITE, Color.TRANSPARENT)
            setScale(0.48f, 0.09f)
            setPosition(-0.52f, 0.82f)
        }
        stream.getGlInterface().addFilter(activeSceneFilter!!)
        prepared = true
        return true
    }

    /**
     * Apply a scene profile to the outgoing GL composition. The screen/game
     * capture remains the base source, while scene title and overlay visibility
     * change in the encoder compositor when the user switches scenes.
     */
    fun updateActiveScene(sceneName: String, browserEnabled: Boolean = false) {
        val safeName = sceneName.filterNot { it.isISOControl() }.trim().take(28)
        if (safeName.isEmpty()) return

        val normalized = safeName.lowercase()
        val isStartingSoon = normalized.contains("starting")
        val isBreak = normalized == "brb" || normalized.contains("break")
        val title = when {
            isStartingSoon -> "STARTING SOON"
            isBreak -> "BE RIGHT BACK"
            else -> safeName.uppercase()
        }
        currentSceneName = safeName
        browserSourceEnabled = browserEnabled
        browserFilter?.setScale(if (browserSourceEnabled) 0.55f else 0f, if (browserSourceEnabled) 0.38f else 0f)
        activeSceneFilter?.setText("SCENE  " + title, 20f, Color.WHITE, Color.TRANSPARENT)

        if (isStartingSoon || isBreak) {
            subscriberCountFilter?.setText(" ", 24f, Color.WHITE, Color.TRANSPARENT)
            subscriberAlertFilter?.setText(" ", 28f, Color.WHITE, Color.TRANSPARENT)
        } else {
            subscriberCountFilter?.setText("SUBS  " + lastSubscriberCount, 24f, Color.WHITE, Color.TRANSPARENT)
            subscriberAlertFilter?.setText(" ", 28f, Color.WHITE, Color.TRANSPARENT)
        }
    }

    /** Display a bounded, event-driven alert in the outgoing stream. */
    fun showSubscriberAlert(eventText: String) {
        val safeText = eventText.filterNot { it.isISOControl() }.trim().take(60)
        if (safeText.isEmpty()) return
        val normalized = currentSceneName.lowercase()
        if (normalized.contains("starting") || normalized == "brb" || normalized.contains("break")) return
        subscriberAlertFilter?.setText(safeText, 28f, Color.WHITE, Color.TRANSPARENT)
    }

    fun hideSubscriberAlert() {
        subscriberAlertFilter?.setText(" ", 28f, Color.WHITE, Color.TRANSPARENT)
    }

    fun updateSubscriberOverlays(count: String, alert: String) {
        lastSubscriberCount = count.filter(Char::isDigit).take(9)
        lastSubscriberAlert = alert.filterNot { it.isISOControl() }.take(60)
        val normalized = currentSceneName.lowercase()
        if (normalized.contains("starting") || normalized == "brb" || normalized.contains("break")) return
        subscriberCountFilter?.setText("SUBS  " + lastSubscriberCount, 24f, Color.WHITE, Color.TRANSPARENT)
        // The alert template is displayed only after an event arrives.
        subscriberAlertFilter?.setText(" ", 28f, Color.WHITE, Color.TRANSPARENT)
    }

    /** Replace the outgoing composition with an opaque privacy frame when enabled. */
    fun setPrivacyShield(enabled: Boolean) {
        if (!prepared) return
        val filter = privacyShieldFilter ?: ImageFilterRender().also {
            it.setScale(1f, 1f)
            it.setPosition(0f, 0f)
            privacyShieldFilter = it
            stream.getGlInterface().addFilter(it)
        }
        val color = if (enabled) Color.BLACK else Color.TRANSPARENT
        val frame = privacyShieldBitmap
            ?: Bitmap.createBitmap(1280, 720, Bitmap.Config.ARGB_8888).also {
                privacyShieldBitmap = it
            }
        frame.eraseColor(color)
        filter.setImage(frame)
    }

    /** Supply a current browser WebView snapshot as a GL-composited scene layer. */
    fun updateBrowserSnapshot(bitmap: Bitmap) {
        if (!prepared || !browserSourceEnabled || bitmap.isRecycled) return
        val safeCopy = bitmap.copy(Bitmap.Config.ARGB_8888, false) ?: return
        val filter = browserFilter ?: ImageFilterRender().also {
            it.setScale(0.55f, 0.38f)
            it.setPosition(0f, 0f)
            browserFilter = it
            stream.getGlInterface().addFilter(it)
        }
        filter.setScale(if (browserSourceEnabled) 0.55f else 0f, if (browserSourceEnabled) 0.38f else 0f)
        filter.setImage(safeCopy)
    }

    fun startRtmp(endpoint: String) {
        require(prepared) { "Prepare screen source before starting stream" }
        val parsed = Uri.parse(endpoint.trim())
        require(
            (parsed.scheme.equals("rtmp", ignoreCase = true) ||
                parsed.scheme.equals("rtmps", ignoreCase = true)) &&
                !parsed.host.isNullOrBlank() &&
                parsed.userInfo == null
        ) { "Enter a valid RTMP/RTMPS server URL and stream key" }
        check(!stream.isStreaming) { "Stream is already active" }
        stream.startStream(endpoint.trim())
    }

    /** Stop RTMP transmission while keeping screen capture prepared. */
    fun stopStreaming() {
        if (stream.isStreaming) stream.stopStream()
    }

    fun stop() {
        runCatching { if (stream.isStreaming) stream.stopStream() }
        runCatching { stream.release() }
        prepared = false
        subscriberCountFilter = null
        subscriberAlertFilter = null
        browserFilter = null
        activeSceneFilter = null
    }
}
