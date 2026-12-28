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
    private var browserFilter: ImageFilterRender? = null
    private var sceneAssetFilter: ImageFilterRender? = null
    private var browserSourceEnabled = true
    private var activeSceneFilter: TextFilterRender? = null
    private var screenVisibilityFilter: ImageFilterRender? = null
    private var screenVisibilityBitmap: Bitmap? = null
    private var screenSourceEnabled = true
    private var privacyShieldFilter: ImageFilterRender? = null
    private var privacyShieldBitmap: Bitmap? = null
    private var currentSceneName = "Gameplay"
    private var prepared = false

    fun prepareScreen(projection: MediaProjection): Boolean {
        if (prepared) return true
        if (!stream.prepareVideo(1280, 720, 1_500_000, fps = 30, iFrameInterval = 2)) {
            android.util.Log.e("RockyStream", "Video encoder preparation failed")
            return false
        }
        // Screen capture must not depend on microphone permission. Audio is optional:
        // if RECORD_AUDIO is denied or the audio device cannot be initialized, keep
        // the video pipeline available instead of stopping the entire capture service.
        runCatching {
            stream.prepareAudio(44_100, false, 64_000, echoCanceler = false, noiseSuppressor = true)
        }.onFailure {
            android.util.Log.w("RockyStream", "Microphone audio unavailable; continuing with video-only capture", it)
        }.onSuccess { audioReady ->
            if (!audioReady) {
                android.util.Log.w("RockyStream", "Microphone audio preparation was rejected; continuing with video-only capture")
            }
        }
        stream.changeVideoSource(ScreenSource(appContext, projection))

        // Insert before text/browser overlays so hidden screen scenes keep their titles visible.
        screenVisibilityFilter = ImageFilterRender().apply {
            setScale(1f, 1f)
            setPosition(0f, 0f)
            val frame = Bitmap.createBitmap(1280, 720, Bitmap.Config.ARGB_8888)
            frame.eraseColor(Color.TRANSPARENT)
            screenVisibilityBitmap = frame
            setImage(frame)
        }
        stream.getGlInterface().addFilter(screenVisibilityFilter!!)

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
    fun updateActiveScene(
        sceneName: String,
        browserEnabled: Boolean = false,
        screenEnabled: Boolean = true
    ) {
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
        setScreenSourceEnabled(screenEnabled)
        browserFilter?.setScale(if (browserSourceEnabled) 0.55f else 0f, if (browserSourceEnabled) 0.38f else 0f)
        activeSceneFilter?.setText("SCENE  " + title, 20f, Color.WHITE, Color.TRANSPARENT)

    }

    /** Toggle the captured screen layer independently for the active scene. */
    private fun setScreenSourceEnabled(enabled: Boolean) {
        screenSourceEnabled = enabled
        val filter = screenVisibilityFilter ?: return
        val frame = screenVisibilityBitmap ?: return
        frame.eraseColor(if (enabled) Color.TRANSPARENT else Color.BLACK)
        filter.setImage(frame)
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

    /** Supply an image/video frame as the active scene's independent media layer. */
    fun updateSceneAssetSnapshot(bitmap: Bitmap?) {
        if (!prepared) return
        if (bitmap == null || bitmap.isRecycled) {
            sceneAssetFilter?.setScale(0f, 0f)
            return
        }
        val safeCopy = bitmap.copy(Bitmap.Config.ARGB_8888, false) ?: return
        val filter = sceneAssetFilter ?: ImageFilterRender().also {
            it.setScale(0.62f, 0.62f)
            it.setPosition(0.30f, -0.25f)
            sceneAssetFilter = it
            stream.getGlInterface().addFilter(it)
        }
        filter.setScale(0.62f, 0.62f)
        filter.setPosition(0.30f, -0.25f)
        filter.setImage(safeCopy)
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
        browserFilter = null
        sceneAssetFilter = null
        activeSceneFilter = null
        screenVisibilityFilter = null
        screenVisibilityBitmap?.let { if (!it.isRecycled) it.recycle() }
        screenVisibilityBitmap = null
        privacyShieldBitmap?.let { if (!it.isRecycled) it.recycle() }
        privacyShieldBitmap = null
        privacyShieldFilter = null
    }
}
