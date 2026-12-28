package com.rocky.live

import android.net.Uri
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import java.io.File
import android.content.Intent
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.projection.MediaProjection
import android.media.MediaMetadataRetriever
import android.os.Handler
import android.os.Looper
import android.view.SurfaceView
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.view.WindowManager
import androidx.compose.ui.viewinterop.AndroidView
import kotlinx.coroutines.delay
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlin.coroutines.resume
import android.os.Bundle
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import java.security.MessageDigest
import java.security.SecureRandom
import java.net.HttpURLConnection
import java.net.URL
import org.json.JSONObject
import android.content.Context
import android.content.BroadcastReceiver
import android.content.IntentFilter
import android.media.projection.MediaProjectionManager
import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp


/**
 * Encrypted local storage for future OAuth access/refresh tokens.
 * AES-GCM keys are generated and kept inside Android Keystore; only ciphertext
 * and the IV are written to private app preferences.
 */
/**
 * OAuth 2.0 PKCE primitives. Each authorization attempt gets a fresh verifier
 * and state value. The caller must compare returned state before exchanging
 * the authorization code, and must never log either value.
 */
private data class OAuthPkceRequest(
    val verifier: String,
    val challenge: String,
    val state: String
)

private object OAuthPkce {
    private val random = SecureRandom()

    fun createRequest(): OAuthPkceRequest {
        val verifierBytes = ByteArray(32).also(random::nextBytes)
        val stateBytes = ByteArray(32).also(random::nextBytes)
        val verifier = Base64.encodeToString(
            verifierBytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
        )
        val state = Base64.encodeToString(
            stateBytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
        )
        val challengeBytes = MessageDigest.getInstance("SHA-256")
            .digest(verifier.toByteArray(Charsets.US_ASCII))
        val challenge = Base64.encodeToString(
            challengeBytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
        )
        return OAuthPkceRequest(verifier, challenge, state)
    }

    fun isValidState(expected: String, returned: String?): Boolean {
        if (returned.isNullOrBlank()) return false
        return MessageDigest.isEqual(
            expected.toByteArray(Charsets.UTF_8),
            returned.toByteArray(Charsets.UTF_8)
        )
    }

    /**
     * Accept an OAuth callback only when its exact redirect URI and state match
     * the values created for the active authorization request.
     */
    fun authorizationCode(
        callback: Uri,
        expectedRedirectUri: String,
        expectedState: String
    ): String? = runCatching {
        if (callback.toString().substringBefore("?").substringBefore("#") !=
            expectedRedirectUri.substringBefore("?").substringBefore("#")) return null
        if (!isValidState(expectedState, callback.getQueryParameter("state"))) return null
        if (callback.getQueryParameter("error") != null) return null
        callback.getQueryParameter("code")?.takeIf { it.isNotBlank() }
    }.getOrNull()
}

private object SecureTokenStore {
    private const val PREFS_NAME = "rocky_live_secure_tokens"
    private val allowedProviders = setOf("google")

    private fun entry(provider: String, kind: String): String {
        require(provider in allowedProviders)
        require(kind == "access" || kind == "refresh")
        return "${provider}_${kind}"
    }

    fun save(context: Context, provider: String, accessToken: String, refreshToken: String?): Boolean =
        runCatching {
            require(accessToken.isNotBlank())
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val editor = prefs.edit()
            editor.putString(entry(provider, "access"), encrypt(provider, accessToken))
            if (refreshToken.isNullOrBlank()) editor.remove(entry(provider, "refresh"))
            else editor.putString(entry(provider, "refresh"), encrypt(provider, refreshToken))
            editor.commit()
        }.getOrDefault(false)

    fun read(context: Context, provider: String, kind: String = "access"): String? = runCatching {
        val packed = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(entry(provider, kind), null) ?: return null
        decrypt(provider, packed)
    }.getOrNull()

    /** Local logout: remove both tokens and the provider's encryption key. */
    fun clear(context: Context, provider: String): Boolean = runCatching {
        require(provider in allowedProviders)
        val removed = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().remove(entry(provider, "access")).remove(entry(provider, "refresh")).commit()
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (keyStore.containsAlias(keyAlias(provider))) keyStore.deleteEntry(keyAlias(provider))
        removed
    }.getOrDefault(false)

    private fun encrypt(provider: String, token: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey(provider))
        val packed = cipher.iv + cipher.doFinal(token.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(packed, Base64.NO_WRAP)
    }

    private fun decrypt(provider: String, encoded: String): String {
        val packed = Base64.decode(encoded, Base64.NO_WRAP)
        require(packed.size > 12)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            getOrCreateKey(provider),
            GCMParameterSpec(128, packed.copyOfRange(0, 12))
        )
        return String(cipher.doFinal(packed.copyOfRange(12, packed.size)), Charsets.UTF_8)
    }

    private fun keyAlias(provider: String) = "rocky_live_${provider}_oauth_v2"

    private fun getOrCreateKey(provider: String): SecretKey {
        require(provider in allowedProviders)
        val alias = keyAlias(provider)
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keyStore.getKey(alias, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return generator.generateKey()
    }
}

private data class LiveChatLine(val author: String, val message: String)

private data class LiveChatPage(
    val messages: List<LiveChatLine>,
    val nextPageToken: String?,
    val pollingIntervalMillis: Long
)

private fun authorizedYouTubeGet(url: String, accessToken: String): JSONObject {
    val connection = (URL(url).openConnection() as HttpURLConnection).apply {
        requestMethod = "GET"
        connectTimeout = 10_000
        readTimeout = 15_000
        setRequestProperty("Authorization", "Bearer $accessToken")
        setRequestProperty("Accept", "application/json")
    }
    try {
        val code = connection.responseCode
        val body = (if (code in 200..299) connection.inputStream else connection.errorStream)
            ?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
        if (code !in 200..299) {
            val apiMessage = runCatching { JSONObject(body).optJSONObject("error")?.optString("message") }.getOrNull()
            throw IllegalStateException(apiMessage?.takeIf { it.isNotBlank() } ?: "YouTube API request failed ($code)")
        }
        return JSONObject(body)
    } finally {
        connection.disconnect()
    }
}

private fun findActiveYouTubeLiveChatId(accessToken: String): String {
    val response = authorizedYouTubeGet(
        "https://www.googleapis.com/youtube/v3/liveBroadcasts?part=snippet&broadcastStatus=active&mine=true&maxResults=5",
        accessToken
    )
    val items = response.optJSONArray("items") ?: throw IllegalStateException("No active YouTube broadcast was found.")
    for (index in 0 until items.length()) {
        val id = items.optJSONObject(index)?.optJSONObject("snippet")?.optString("liveChatId")
        if (!id.isNullOrBlank()) return id
    }
    throw IllegalStateException("The active YouTube broadcast has no live chat.")
}

private fun fetchYouTubeLiveChatPage(
    accessToken: String,
    liveChatId: String,
    pageToken: String?
): LiveChatPage {
    val encodedId = java.net.URLEncoder.encode(liveChatId, "UTF-8")
    val tokenQuery = pageToken?.let { "&pageToken=" + java.net.URLEncoder.encode(it, "UTF-8") }.orEmpty()
    val response = authorizedYouTubeGet(
        "https://www.googleapis.com/youtube/v3/liveChat/messages?part=snippet,authorDetails&liveChatId=$encodedId&maxResults=200$tokenQuery",
        accessToken
    )
    val items = response.optJSONArray("items")
    val messages = mutableListOf<LiveChatLine>()
    if (items != null) for (index in 0 until items.length()) {
        val item = items.optJSONObject(index) ?: continue
        val snippet = item.optJSONObject("snippet") ?: continue
        val author = item.optJSONObject("authorDetails")?.optString("displayName")
            ?.takeIf { it.isNotBlank() } ?: "Viewer"
        val message = snippet.optString("displayMessage").orEmpty()
        if (message.isNotBlank()) messages.add(LiveChatLine(author, message.take(500)))

    }
    return LiveChatPage(
        messages = messages,
        nextPageToken = response.optString("nextPageToken").takeIf { it.isNotBlank() },
        pollingIntervalMillis = response.optLong("pollingIntervalMillis", 5000L).coerceIn(2000L, 30_000L)
    )
}

/**
 * Obtain a current foreground access token through Google Identity Services.
 * Calling authorize again after consent lets Play services return a cached
 * valid token or obtain a fresh one without asking the user again.
 */
private suspend fun requestCurrentYouTubeAccessToken(context: Context): String? =
    kotlinx.coroutines.suspendCancellableCoroutine { continuation ->
        val activity = context.findComponentActivity()
        if (activity == null) {
            continuation.resume(null)
            return@suspendCancellableCoroutine
        }
        val request = com.google.android.gms.auth.api.identity.AuthorizationRequest
            .builder()
            .setRequestedScopes(
                listOf(com.google.android.gms.common.api.Scope(
                    "https://www.googleapis.com/auth/youtube.readonly"
                ))
            )
            .build()
        com.google.android.gms.auth.api.identity.Identity
            .getAuthorizationClient(activity)
            .authorize(request)
            .addOnSuccessListener { authorization ->
                // A resolution means new consent/account selection is required;
                // leave that explicit action to the Connect button.
                val token = if (authorization.hasResolution()) null else authorization.accessToken
                if (continuation.isActive) continuation.resume(token?.takeIf { it.isNotBlank() })
            }
            .addOnFailureListener {
                if (continuation.isActive) continuation.resume(null)
            }
    }

private val Bg = Color(0xFF090D14)
private val Panel = Color(0xFF151C28)
private val Accent = Color(0xFFFF8A1F)
private val Muted = Color(0xFF9AA7B8)
private val destinations = listOf("YouTube Full Live", "YouTube Vertical Live")

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { RockyLiveApp() }
    }
}

@Composable
fun RockyLiveApp() {
    val context = androidx.compose.ui.platform.LocalContext.current
    val studioPrefs = remember(context) {
        context.getSharedPreferences("rocky_live_studio_settings", Context.MODE_PRIVATE)
    }
    var tab by remember { mutableStateOf("Studio") }
    var resolution by remember { mutableStateOf(studioPrefs.getString("resolution", "720p") ?: "720p") }
    var shieldEnabled by remember { mutableStateOf(studioPrefs.getBoolean("privacy_shield", false)) }
    // Protect ROCKY LIVE's own UI from screenshots and MediaProjection capture.
    // This does not hide notifications or content belonging to other apps.
    DisposableEffect(context, shieldEnabled) {
        val window = (context as? android.app.Activity)?.window
        val originalSecure = window?.let {
            (it.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        } ?: false
        if (shieldEnabled) {
            window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        onDispose {
            if (originalSecure) window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            else window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
    var dialog by remember { mutableStateOf("") }
    var newSceneName by remember { mutableStateOf("") }
    var browserUrl by remember { mutableStateOf(studioPrefs.getString("browser_url", "https://example.com") ?: "https://example.com") }
    var browserAdded by remember { mutableStateOf(studioPrefs.getBoolean("browser_added", false)) }
    var browserWebView by remember { mutableStateOf<WebView?>(null) }
    var browserCaptureWebView by remember { mutableStateOf<WebView?>(null) }
    var browserPageReady by remember { mutableStateOf(false) }
    val initialScenes = remember(studioPrefs) {
        studioPrefs.getString("scene_names", null)
            ?.split("\n")
            ?.filter { it.isNotBlank() }
            ?.take(20)
            ?.ifEmpty { listOf("Gameplay", "Starting Soon", "BRB") }
            ?: listOf("Gameplay", "Starting Soon", "BRB")
    }
    val scenes = remember { mutableStateListOf<String>().apply { addAll(initialScenes) } }
    val sceneBrowserEnabled = remember {
        val saved = studioPrefs.getString("scene_browser_enabled", "").orEmpty()
            .split("\n").filter { it.isNotBlank() }.toSet()
        mutableStateMapOf<String, Boolean>().apply {
            scenes.forEach { scene ->
                val defaultEnabled = !scene.lowercase().let { it.contains("starting") || it == "brb" || it.contains("break") }
                put(scene, if (studioPrefs.contains("scene_browser_enabled")) scene in saved else defaultEnabled)
            }
        }
    }
    val sceneScreenEnabled = remember {
        val saved = studioPrefs.getString("scene_screen_enabled", "").orEmpty()
            .split("\n").filter { it.isNotBlank() }.toSet()
        mutableStateMapOf<String, Boolean>().apply {
            scenes.forEach { scene ->
                val defaultEnabled = !scene.lowercase().let { it.contains("starting") || it == "brb" || it.contains("break") }
                put(scene, if (studioPrefs.contains("scene_screen_enabled")) scene in saved else defaultEnabled)
            }
        }
    }
    var activeScene by remember {
        mutableStateOf(studioPrefs.getString("active_scene", null)?.takeIf { it in initialScenes } ?: initialScenes.first())
    }
    val sceneBrowserUrls = remember {
        val saved = runCatching {
            JSONObject(studioPrefs.getString("scene_browser_urls", "{}") ?: "{}")
        }.getOrNull()
        mutableStateMapOf<String, String>().apply {
            scenes.forEach { scene ->
                put(scene, saved?.optString(scene)?.takeIf { it.startsWith("https://") } ?: browserUrl)
            }
        }
    }
    val activeBrowserUrl = sceneBrowserUrls[activeScene] ?: browserUrl
    val sceneMediaUris = remember {
        val saved = runCatching { JSONObject(studioPrefs.getString("scene_media_uris", "{}") ?: "{}") }.getOrNull()
        mutableStateMapOf<String, String>().apply {
            scenes.forEach { scene -> put(scene, saved?.optString(scene)?.takeIf { it.startsWith("content://") } ?: "") }
        }
    }
    val sceneMediaPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            runCatching { context.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION) }
            sceneMediaUris[activeScene] = uri.toString()
        }
    }
    val destinationsSelected = remember { mutableStateListOf("YouTube") }
    val destinations = listOf("YouTube")
    var screenCaptureActive by remember { mutableStateOf(false) }
    var overlayPermissionGranted by remember {
        mutableStateOf(Build.VERSION.SDK_INT < Build.VERSION_CODES.M || android.provider.Settings.canDrawOverlays(context))
    }
    val overlayPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        overlayPermissionGranted = Build.VERSION.SDK_INT < Build.VERSION_CODES.M ||
            android.provider.Settings.canDrawOverlays(context)
    }
    var rtmpServerUrl by remember { mutableStateOf("rtmp://a.rtmp.youtube.com/live2") }
    var rtmpStreamKey by remember { mutableStateOf("") }
    var streamStartMessage by remember { mutableStateOf("") }
    var streamActive by remember { mutableStateOf(false) }
    var streamStatus by remember { mutableStateOf("OFFLINE") }
    val liveChatLines = remember { mutableStateListOf<LiveChatLine>() }
    var liveChatStatus by remember { mutableStateOf("Chat is idle.") }
    var liveChatRetryKey by remember { mutableStateOf(0) }

    DisposableEffect(context) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(receiverContext: Context?, intent: Intent?) {
                when (intent?.action) {
                    ScreenCaptureService.ACTION_STREAM_STATUS -> {
                        val status = intent.getStringExtra(ScreenCaptureService.EXTRA_STREAM_STATUS) ?: "OFFLINE"
                        streamStatus = status
                        streamActive = status == "CONNECTING" || status == "LIVE"
                        streamStartMessage = when (status) {
                            "LIVE" -> "Streaming connection established."
                            "CONNECTING" -> "Connecting to streaming platform…"
                            "FAILED" -> "Stream connection failed. Check the platform URL and stream key."
                            else -> if (streamStatus == "OFFLINE") "Stream is offline." else ""
                        }
                    }
                    ScreenCaptureService.ACTION_CAPTURE_STATUS -> {
                        val status = intent.getStringExtra(ScreenCaptureService.EXTRA_CAPTURE_STATUS) ?: "FAILED"
                        screenCaptureActive = status == "READY"
                        if (status == "FAILED") {
                            val detail = intent.getStringExtra(ScreenCaptureService.EXTRA_CAPTURE_MESSAGE)
                            streamStartMessage = detail?.takeIf { it.isNotBlank() }
                                ?.let { "Screen capture failed: " + it.take(140) }
                                ?: "Screen capture could not start. Please grant permission and try again."
                        } else if (status == "STOPPED") {
                            streamStartMessage = "Screen capture stopped."
                        } else if (status == "READY") {
                            streamStartMessage = "Screen capture is ready."
                        }
                    }
                }
            }
        }
        val filter = IntentFilter(ScreenCaptureService.ACTION_STREAM_STATUS).apply {
            addAction(ScreenCaptureService.ACTION_CAPTURE_STATUS)
        }
        if (Build.VERSION.SDK_INT >= 33) context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        else @Suppress("DEPRECATION") context.registerReceiver(receiver, filter)
        onDispose { runCatching { context.unregisterReceiver(receiver) } }
    }
    val youtubeAccessToken = remember(context, tab) { SecureTokenStore.read(context, "google") }
    LaunchedEffect(tab, streamStatus, youtubeAccessToken, liveChatRetryKey) {
        if (tab != "Chat" || streamStatus != "LIVE") {
            liveChatStatus = if (tab == "Chat") "Start a YouTube live stream to load its chat." else "Chat is idle."
            return@LaunchedEffect
        }
        if (youtubeAccessToken.isNullOrBlank()) {
            liveChatStatus = "Connect YouTube in Settings to load live chat."
            return@LaunchedEffect
        }

        liveChatLines.clear()
        var reconnectAttempt = 0
        while (tab == "Chat" && streamStatus == "LIVE") {
            try {
                liveChatStatus = if (reconnectAttempt == 0) {
                    "Refreshing YouTube authorization…"
                } else {
                    "Reconnecting to YouTube chat ($reconnectAttempt/5)…"
                }
                val currentToken = requestCurrentYouTubeAccessToken(context) ?: youtubeAccessToken
                if (currentToken.isNullOrBlank()) {
                    throw IllegalStateException("Reconnect YouTube in Settings to continue.")
                }
                SecureTokenStore.save(context, "google", currentToken, null)
                liveChatStatus = "Finding your active YouTube broadcast…"
                val liveChatId = withContext(Dispatchers.IO) {
                    findActiveYouTubeLiveChatId(currentToken)
                }
                var pageToken: String? = null
                var consecutivePollFailures = 0
                while (tab == "Chat" && streamStatus == "LIVE") {
                    val page = try {
                        withContext(Dispatchers.IO) {
                            fetchYouTubeLiveChatPage(currentToken, liveChatId, pageToken)
                        }.also { consecutivePollFailures = 0 }
                    } catch (cancelled: kotlinx.coroutines.CancellationException) {
                        throw cancelled
                    } catch (error: Exception) {
                        consecutivePollFailures += 1
                        liveChatStatus = "Chat interrupted. Reconnecting ($consecutivePollFailures/5)…"
                        if (consecutivePollFailures >= 5) throw error
                        delay((consecutivePollFailures * 2000L).coerceAtMost(10_000L))
                        continue
                    }
                    page.messages.forEach { line ->
                        liveChatLines.add(line)
                        if (liveChatLines.size > 150) liveChatLines.removeAt(0)
                    }
                    pageToken = page.nextPageToken
                    liveChatStatus = "YouTube chat connected · " + liveChatLines.size + " recent messages"
                    delay(page.pollingIntervalMillis)
                }
                reconnectAttempt = 0
                break
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                reconnectAttempt += 1
                val reason = error.message?.take(140) ?: "YouTube chat connection failed."
                liveChatStatus = "$reason Retrying ($reconnectAttempt/5)…"
                if (reconnectAttempt >= 5) {
                    liveChatStatus = "$reason Tap RECONNECT CHAT to try again."
                    break
                }
                delay((reconnectAttempt * 3000L).coerceAtMost(15_000L))
            }
        }
    }

    LaunchedEffect(
        scenes.toList(), sceneBrowserEnabled.toMap(), sceneScreenEnabled.toMap(), sceneBrowserUrls.toMap(), activeScene, resolution, shieldEnabled, browserUrl, browserAdded,
        screenCaptureActive
    ) {
        studioPrefs.edit()
            .putString("scene_names", scenes.joinToString("\n"))
            .putString("active_scene", activeScene)
            .putString("scene_browser_enabled", sceneBrowserEnabled.filterValues { it }.keys.joinToString("\n"))
            .putString("scene_screen_enabled", sceneScreenEnabled.filterValues { it }.keys.joinToString("\n"))
            .putString("scene_browser_urls", JSONObject().apply {
                sceneBrowserUrls.forEach { (scene, url) -> put(scene, url) }
            }.toString())
            .putString("scene_media_uris", JSONObject().apply {
                sceneMediaUris.forEach { (scene, uri) -> put(scene, uri) }
            }.toString())
            .putString("resolution", resolution)
            .putBoolean("privacy_shield", shieldEnabled)
            .putString("browser_url", browserUrl)
            .putBoolean("browser_added", browserAdded)
            .apply()
        if (screenCaptureActive) {
            context.startService(Intent(context, ScreenCaptureService::class.java).apply {
                action = ScreenCaptureService.ACTION_UPDATE_SCENE
                putExtra(ScreenCaptureService.EXTRA_ACTIVE_SCENE, activeScene)
                putExtra(ScreenCaptureService.EXTRA_SCENE_BROWSER_ENABLED, sceneBrowserEnabled[activeScene] == true && browserAdded)
                putExtra(ScreenCaptureService.EXTRA_SCENE_SCREEN_ENABLED, sceneScreenEnabled[activeScene] != false)
            })
            context.startService(Intent(context, ScreenCaptureService::class.java).apply {
                action = ScreenCaptureService.ACTION_UPDATE_PRIVACY_SHIELD
                putExtra(ScreenCaptureService.EXTRA_PRIVACY_SHIELD_ENABLED, shieldEnabled)
            })
        }
    }

    // Capture from a dedicated persistent WebView, so the browser source keeps
    // updating even when the user leaves the Scenes tab. Keep the frame rate
    // bounded to reduce CPU, memory and encoder pressure on lower-RAM phones.
    LaunchedEffect(browserAdded, activeBrowserUrl, browserPageReady, screenCaptureActive, activeScene, sceneBrowserEnabled[activeScene]) {
        // Wait for the page to finish loading; never stream an initial blank frame.
        while (browserAdded && browserPageReady && screenCaptureActive && sceneBrowserEnabled[activeScene] == true) {
            val webView = browserCaptureWebView
            if (webView != null) {
                runCatching {
                    val frame = Bitmap.createBitmap(480, 270, Bitmap.Config.ARGB_8888)
                    try {
                        webView.draw(Canvas(frame))
                        val snapshot = withContext(Dispatchers.IO) {
                            File.createTempFile("rocky_browser_", ".jpg", context.cacheDir).also { file ->
                                file.outputStream().use { output ->
                                    check(frame.compress(Bitmap.CompressFormat.JPEG, 68, output)) {
                                        "Unable to encode browser source snapshot"
                                    }
                                }
                            }
                        }
                        try {
                            context.startService(Intent(context, ScreenCaptureService::class.java).apply {
                                action = ScreenCaptureService.ACTION_UPDATE_BROWSER_SOURCE
                                putExtra(ScreenCaptureService.EXTRA_BROWSER_SNAPSHOT_PATH, snapshot.absolutePath)
                            })
                        } catch (error: Throwable) {
                            snapshot.delete()
                            throw error
                        }
                    } finally {
                        frame.recycle()
                    }
                }
            }
            // 4 FPS is a bounded overlay refresh; screen/game video remains 30 FPS.
            delay(250)
        }
    }

    // Decode only the active scene's media. Video refresh is capped at 2 FPS
    // and frames are scaled before transfer to keep memory and CPU use bounded.
    LaunchedEffect(activeScene, sceneMediaUris[activeScene], screenCaptureActive) {
        val rawUri = sceneMediaUris[activeScene].orEmpty()
        if (!screenCaptureActive) return@LaunchedEffect
        if (rawUri.isBlank()) {
            context.startService(Intent(context, ScreenCaptureService::class.java).apply {
                action = ScreenCaptureService.ACTION_UPDATE_SCENE_ASSET
                putExtra(ScreenCaptureService.EXTRA_SCENE_ASSET_PATH, "")
            })
            return@LaunchedEffect
        }
        val mediaUri = Uri.parse(rawUri)
        val mime = runCatching { context.contentResolver.getType(mediaUri).orEmpty() }.getOrDefault("")
        val video = mime.startsWith("video/")
        val retriever = if (video) MediaMetadataRetriever().also {
            it.setDataSource(context, mediaUri)
        } else null
        try {
            var timestampUs = 0L
            do {
                val decoded = if (video) {
                    retriever?.getFrameAtTime(timestampUs, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
                        .also { timestampUs += 500_000L }
                } else {
                    context.contentResolver.openInputStream(mediaUri)?.use { BitmapFactory.decodeStream(it) }
                }
                if (decoded != null) {
                    try {
                        val scaled = Bitmap.createScaledBitmap(decoded, 480, 270, true)
                        val file = withContext(Dispatchers.IO) {
                            File.createTempFile("rocky_media_", ".jpg", context.cacheDir).also { output ->
                                output.outputStream().use { stream ->
                                    check(scaled.compress(Bitmap.CompressFormat.JPEG, 70, stream))
                                }
                            }
                        }
                        scaled.recycle()
                        context.startService(Intent(context, ScreenCaptureService::class.java).apply {
                            action = ScreenCaptureService.ACTION_UPDATE_SCENE_ASSET
                            putExtra(ScreenCaptureService.EXTRA_SCENE_ASSET_PATH, file.absolutePath)
                        })
                    } finally { decoded.recycle() }
                }
                if (!video) break
                delay(500)
            } while (screenCaptureActive && sceneMediaUris[activeScene] == rawUri)
        } catch (error: Exception) {
            streamStartMessage = "Unable to load this scene media file."
        } finally {
            runCatching { retriever?.release() }
        }
    }

    val projectionManager = remember(context) {
        context.getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
    }
    val capturePermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val data = result.data
        if (result.resultCode == android.app.Activity.RESULT_OK && data != null) {
            val serviceIntent = Intent(context, ScreenCaptureService::class.java).apply {
                putExtra(ScreenCaptureService.EXTRA_RESULT_CODE, result.resultCode)
                putExtra(ScreenCaptureService.EXTRA_RESULT_DATA, data)
            }
            screenCaptureActive = false
            streamStartMessage = "Preparing screen capture…"
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(serviceIntent)
                } else {
                    context.startService(serviceIntent)
                }
            }.onFailure { error ->
                screenCaptureActive = false
                streamStartMessage = when (error) {
                    is SecurityException -> "Android blocked screen capture startup. Check Screen Capture and foreground-service permissions."
                    else -> "Unable to start screen capture: " + (error.message ?: "unknown system error").take(120)
                }
            }
        } else {
            screenCaptureActive = false
            streamStartMessage = "Screen capture permission was not granted."
        }
    }

    MaterialTheme(colorScheme = darkColorScheme(primary = Accent, background = Bg, surface = Panel)) {
        Scaffold(
            containerColor = Bg,
            bottomBar = {
                NavigationBar(containerColor = Panel, contentColor = Color.White) {
                    listOf("Studio", "Scenes", "Chat", "Settings").forEach { item ->
                        NavigationBarItem(
                            selected = tab == item,
                            onClick = { tab = item },
                            icon = {
                                Icon(
                                    when (item) {
                                        "Studio" -> Icons.Default.Podcasts
                                        "Scenes" -> Icons.Default.Layers
                                        "Chat" -> Icons.Default.Chat
                                        else -> Icons.Default.Settings
                                    }, contentDescription = item
                                )
                            },
                            label = { Text(item, fontSize = 10.sp) },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = Accent,
                                selectedTextColor = Accent,
                                indicatorColor = Color(0xFF3B2A1B),
                                unselectedIconColor = Muted,
                                unselectedTextColor = Muted
                            )
                        )
                    }
                }
            }
        ) { padding ->
            LazyColumn(
                modifier = Modifier.fillMaxSize().padding(padding).padding(horizontal = 16.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
                contentPadding = PaddingValues(top = 20.dp, bottom = 22.dp)
            ) {
                item {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("ROCKY PLAYZ", color = Accent, fontSize = 11.sp, fontWeight = FontWeight.Black, letterSpacing = 2.sp)
                            Text("ROCKY LIVE", color = Color.White, fontSize = 27.sp, fontWeight = FontWeight.Black)
                            Text("MOBILE STREAMING STUDIO", color = Muted, fontSize = 10.sp, letterSpacing = 1.5.sp)
                        }
                        Surface(color = Color(0xFF202B39), shape = RoundedCornerShape(50)) {
                            Text(streamStatus, color = if (streamStatus == "LIVE") Color(0xFF55D68B) else if (streamStatus == "FAILED") Color(0xFFFF6B6B) else Muted, modifier = Modifier.padding(horizontal = 13.dp, vertical = 8.dp), fontSize = 10.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                }
                when (tab) {
                    "Studio" -> {
                        item {
                            PanelCard {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Column(Modifier.weight(1f)) {
                                        Text("DESTINATION", color = Muted, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            Icon(Icons.Default.PlayCircle, null, tint = Accent, modifier = Modifier.size(20.dp))
                                            Spacer(Modifier.width(8.dp))
                                            Text("YouTube", color = Color.White, fontWeight = FontWeight.SemiBold)
                                        }
                                    }
                                    Checkbox(
                                        checked = destinationsSelected.contains("YouTube"),
                                        onCheckedChange = { checked ->
                                            if (checked && !destinationsSelected.contains("YouTube")) destinationsSelected.add("YouTube")
                                            if (!checked) destinationsSelected.remove("YouTube")
                                        }
                                    )
                                }
                                HorizontalDivider(color = Color(0xFF293344))
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Column(Modifier.weight(1f)) {
                                        Text("OUTPUT", color = Muted, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                        Text("Resolution", color = Color.White, fontWeight = FontWeight.SemiBold)
                                    }
                                    Choice("720p", resolution == "720p") {
                                        resolution = "720p"
                                        studioPrefs.edit().putString("resolution", "720p").apply()
                                    }
                                    Choice("1080p", resolution == "1080p") {
                                        resolution = "1080p"
                                        studioPrefs.edit().putString("resolution", "1080p").apply()
                                    }
                                }
                            }
                        }
                        item {
                            PanelCard {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(Icons.Default.Shield, null, tint = Accent, modifier = Modifier.size(23.dp))
                                    Spacer(Modifier.width(9.dp))
                                    Column(Modifier.weight(1f)) {
                                        Text("PRIVACY SHIELD", color = Color.White, fontWeight = FontWeight.Bold)
                                        Text(if (shieldEnabled) "Enabled" else "Disabled", color = Muted, fontSize = 10.sp)
                                    }
                                    Switch(
                                        checked = shieldEnabled,
                                        onCheckedChange = {
                                            shieldEnabled = it
                                            studioPrefs.edit().putBoolean("privacy_shield", it).apply()
                                        }
                                    )
                                }
                                Text(
                                    "Protects this app's own screens. It cannot hide other apps' notifications.",
                                    color = Muted,
                                    fontSize = 10.sp
                                )
                            }
                        }
                        item {
                            if (!streamActive) {
                                Button(
                                    onClick = { dialog = "stream_setup" },
                                    modifier = Modifier.fillMaxWidth().height(56.dp),
                                    colors = ButtonDefaults.buttonColors(containerColor = Accent)
                                ) {
                                    Icon(Icons.Default.Podcasts, null)
                                    Spacer(Modifier.width(8.dp))
                                    Text("START STREAM", fontWeight = FontWeight.Black)
                                }
                            } else {
                                OutlinedButton(
                                    onClick = {
                                        val stopIntent = Intent(context, ScreenCaptureService::class.java).apply {
                                            action = ScreenCaptureService.ACTION_STOP_STREAM
                                        }
                                        runCatching { context.startService(stopIntent) }
                                            .onSuccess { streamStartMessage = "Stop requested. Waiting for stream service confirmation." }
                                            .onFailure { streamStartMessage = "Stop request failed. Check capture service." }
                                    },
                                    modifier = Modifier.fillMaxWidth().height(56.dp)
                                ) {
                                    Icon(Icons.Default.StopCircle, null)
                                    Spacer(Modifier.width(8.dp))
                                    Text("STOP STREAM", fontWeight = FontWeight.Black)
                                }
                            }
                            if (streamStartMessage.isNotBlank()) Text(streamStartMessage, color = Muted, fontSize = 10.sp)
                        }
                    }
                    "Scenes" -> {
                        item {
                            PanelCard {
                                Text("SCENE COLLECTION", color = Muted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                Text("Choose the scene to prepare", color = Color.White, fontWeight = FontWeight.SemiBold)
                                scenes.forEach { scene ->
                                    Surface(
                                        onClick = { activeScene = scene },
                                        color = if (activeScene == scene) Color(0xFF3B2A1B) else Color(0xFF202B39),
                                        shape = RoundedCornerShape(12.dp),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                                            Icon(Icons.Default.Layers, null, tint = if (activeScene == scene) Accent else Muted)
                                            Spacer(Modifier.width(12.dp))
                                            Text(scene, color = Color.White, modifier = Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                                            if (activeScene == scene) Icon(Icons.Default.CheckCircle, null, tint = Accent)
                                        }
                                    }
                                }
                                OutlinedButton(onClick = { newSceneName = ""; dialog = "new_scene" }, modifier = Modifier.fillMaxWidth()) {
                                    Icon(Icons.Default.Add, null)
                                    Spacer(Modifier.width(6.dp))
                                    Text("CREATE SCENE")
                                }
                                OutlinedButton(
                                    onClick = { if (scenes.size > 1) { sceneBrowserEnabled.remove(activeScene); sceneScreenEnabled.remove(activeScene); sceneBrowserUrls.remove(activeScene); scenes.remove(activeScene); activeScene = scenes.first() } },
                                    enabled = scenes.size > 1,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Icon(Icons.Default.DeleteOutline, null)
                                    Spacer(Modifier.width(6.dp))
                                    Text("DELETE SELECTED SCENE")
                                }
                            }
                        }
                        item {
                            PanelCard {
                                Text("LIVE SCENE PREVIEW", color = Muted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                Box(
                                    Modifier.fillMaxWidth().aspectRatio(16f / 9f)
                                        .background(Color(0xFF05080D), RoundedCornerShape(12.dp)),
                                    contentAlignment = Alignment.Center
                                ) {
                                    if (browserAdded && sceneBrowserEnabled[activeScene] == true) {
                                        AndroidView(
                                            modifier = Modifier.fillMaxSize(),
                                            factory = { viewContext ->
                                                WebView(viewContext).apply {
                                                    browserWebView = this
                                                    setBackgroundColor(android.graphics.Color.BLACK)
                                                    settings.javaScriptEnabled = true
                                                    settings.domStorageEnabled = true
                                                    settings.loadsImagesAutomatically = true
                                                    settings.javaScriptCanOpenWindowsAutomatically = true
                                                    settings.mediaPlaybackRequiresUserGesture = false
                                                    settings.allowFileAccess = false
                                                    settings.allowContentAccess = false
                                                    settings.mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW
                                                    android.webkit.CookieManager.getInstance().setAcceptThirdPartyCookies(this, true)
                                                    webChromeClient = android.webkit.WebChromeClient()
                                                    webViewClient = object : WebViewClient() {
                                                        override fun shouldOverrideUrlLoading(
                                                            view: WebView,
                                                            request: WebResourceRequest
                                                        ): Boolean {
                                                            return request.url.scheme != "https"
                                                        }
                                                    }
                                                    loadUrl(activeBrowserUrl)
                                                }
                                            },
                                            update = { webView ->
                                                if (webView.url != activeBrowserUrl) {
                                                    browserPageReady = false
                                                    webView.loadUrl(activeBrowserUrl)
                                                }
                                            }
                                        )
                                    } else {
                                        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(7.dp)) {
                                            Icon(Icons.Default.Layers, null, tint = Accent, modifier = Modifier.size(30.dp))
                                            Text(activeScene.uppercase(), color = Color.White, fontWeight = FontWeight.Black)
                                            Text(if (sceneScreenEnabled[activeScene] == true) "Screen capture source enabled" else "No visible source in this scene", color = Muted, fontSize = 9.sp)
                                        }
                                    }
                                }
                                Text("Scene selection updates the outgoing compositor and browser source visibility.", color = Muted, fontSize = 10.sp)
                            }
                        }
                        item {
                            PanelCard {
                                Text("SCENE SOURCES", color = Muted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                Text("Active scene: $activeScene", color = Color.White, fontWeight = FontWeight.SemiBold)
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text("Screen / game capture in this scene", color = Color.White, modifier = Modifier.weight(1f), fontSize = 12.sp)
                                    Switch(
                                        checked = sceneScreenEnabled[activeScene] != false,
                                        onCheckedChange = { enabled -> sceneScreenEnabled[activeScene] = enabled }
                                    )
                                }
                                Text("Turn screen capture off for Starting Soon or BRB scenes while keeping the stream active.", color = Muted, fontSize = 10.sp)
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text("Browser source in this scene", color = Color.White, modifier = Modifier.weight(1f), fontSize = 12.sp)
                                    Switch(
                                        checked = sceneBrowserEnabled[activeScene] == true && browserAdded,
                                        enabled = browserAdded,
                                        onCheckedChange = { enabled -> sceneBrowserEnabled[activeScene] = enabled }
                                    )
                                }
                                Text(
                                    if (browserAdded) "Toggle this source independently for the selected scene." else "Add a browser source below to enable it per scene.",
                                    color = Muted, fontSize = 10.sp
                                )
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(Icons.Default.Language, null, tint = Accent)
                                    Spacer(Modifier.width(10.dp))
                                    Column(Modifier.weight(1f)) {
                                        Text("Browser source", color = Color.White, fontWeight = FontWeight.SemiBold)
                                        Text(if (browserAdded) activeBrowserUrl else "Not added", color = Muted, fontSize = 10.sp)
                                    }
                                    if (browserAdded) TextButton(onClick = { browserAdded = false }) { Text("REMOVE") }
                                }
                                OutlinedButton(onClick = { browserUrl = activeBrowserUrl; dialog = "browser" }, modifier = Modifier.fillMaxWidth()) {
                                    Icon(Icons.Default.Language, null)
                                    Spacer(Modifier.width(6.dp))
                                    Text(if (browserAdded) "EDIT BROWSER SOURCE" else "ADD BROWSER SOURCE")
                                }
                                Text("Browser source keeps updating in the background while screen capture is active, even when you switch tabs.", color = Muted, fontSize = 10.sp)
                                HorizontalDivider(color = Color(0xFF293548))
                                Text("IMAGE / VIDEO SOURCE", color = Muted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                Text(
                                    if (sceneMediaUris[activeScene].isNullOrBlank()) "No media selected for this scene."
                                    else "Image/video source selected for this scene.",
                                    color = Muted, fontSize = 10.sp
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                                    OutlinedButton(
                                        onClick = { sceneMediaPicker.launch(arrayOf("image/*", "video/*")) },
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Icon(Icons.Default.AddPhotoAlternate, null)
                                        Spacer(Modifier.width(5.dp))
                                        Text("ADD IMAGE / VIDEO")
                                    }
                                    if (!sceneMediaUris[activeScene].isNullOrBlank()) {
                                        TextButton(onClick = { sceneMediaUris[activeScene] = "" }) { Text("REMOVE") }
                                    }
                                }
                                Text("Media selection is saved separately for each scene.", color = Muted, fontSize = 10.sp)
                                HorizontalDivider(color = Color(0xFF293548))
                                Text("SCREEN / GAME CAPTURE", color = Muted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                Text(
                                    if (screenCaptureActive) "Screen capture permission accepted; 720p30 scene/encoder pipeline prepared."
                                    else "Capture your Android screen or a game after Android's system consent prompt.",
                                    color = if (screenCaptureActive) Accent else Muted,
                                    fontSize = 10.sp
                                )
                                Button(
                                    onClick = {
                                        if (!screenCaptureActive) capturePermissionLauncher.launch(projectionManager.createScreenCaptureIntent())
                                    },
                                    enabled = !screenCaptureActive,
                                    modifier = Modifier.fillMaxWidth(),
                                    colors = ButtonDefaults.buttonColors(containerColor = Accent)
                                ) {
                                    Icon(Icons.Default.ScreenShare, null)
                                    Spacer(Modifier.width(6.dp))
                                    Text("START SCREEN CAPTURE")
                                }
                                if (screenCaptureActive) {
                                    OutlinedButton(
                                        onClick = {
                                            context.startService(Intent(context, ScreenCaptureService::class.java).apply {
                                                action = ScreenCaptureService.ACTION_STOP
                                            })
                                            screenCaptureActive = false
                                        },
                                        modifier = Modifier.fillMaxWidth()
                                    ) { Text("STOP SCREEN CAPTURE") }
                                }
                                Text("Screen/game capture is the base layer. Browser source is composited as an additional layer and keeps updating while capture is active.", color = Muted, fontSize = 10.sp)
                            }
                        }
                    }
                    "Chat" -> {
                        item {
                            PanelCard {
                                Icon(Icons.Default.Chat, null, tint = Accent, modifier = Modifier.size(34.dp))
                                Text("LIVE CHAT", color = Color.White, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                                Text(liveChatStatus, color = Muted, fontSize = 11.sp)
                                Text("YouTube chat loads from the connected account while a YouTube stream is LIVE.", color = Muted, fontSize = 10.sp)
                                OutlinedButton(
                                    onClick = {
                                        liveChatRetryKey += 1
                                        liveChatStatus = "Reconnecting to YouTube chat…"
                                    },
                                    enabled = streamStatus == "LIVE",
                                    modifier = Modifier.fillMaxWidth()
                                ) { Text("RECONNECT CHAT") }
                            }
                        }
                        items(liveChatLines.size) { index ->
                            val line = liveChatLines[index]
                            PanelCard {
                                Text(line.author, color = Accent, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                Text(line.message, color = Color.White, fontSize = 13.sp)
                            }
                        }
                    }
                    else -> {
                        item { YouTubeAccountSection(context) }
                        item {
                            PanelCard {
                                Text("APP SETTINGS", color = Muted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                Text("ROCKY LIVE", color = Color.White, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                                Text("Application ID: com.rocky.live", color = Muted, fontSize = 11.sp)
                                HorizontalDivider(color = Color(0xFF293548))
                                Text("Display over other apps", color = Color.White, fontWeight = FontWeight.SemiBold)
                                Text(
                                    if (overlayPermissionGranted) "Overlay permission is enabled."
                                    else "Enable this only if you want ROCKY LIVE floating controls. It is not required for screen capture.",
                                    color = if (overlayPermissionGranted) Accent else Muted,
                                    fontSize = 11.sp
                                )
                                OutlinedButton(
                                    onClick = {
                                        overlayPermissionGranted = Build.VERSION.SDK_INT < Build.VERSION_CODES.M ||
                                            android.provider.Settings.canDrawOverlays(context)
                                        if (!overlayPermissionGranted) {
                                            val overlayIntent = Intent(
                                                android.provider.Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                                                Uri.parse("package:" + context.packageName)
                                            )
                                            runCatching { overlayPermissionLauncher.launch(overlayIntent) }
                                                .onFailure { streamStartMessage = "Unable to open overlay permission settings." }
                                        }
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(if (overlayPermissionGranted) "OVERLAY PERMISSION ENABLED" else "GRANT OVERLAY PERMISSION")
                                }
                                HorizontalDivider(color = Color(0xFF293548))
                                Text("Security", color = Color.White, fontWeight = FontWeight.SemiBold)
                                Text("Encrypted local token storage and OAuth PKCE helpers are present. Provider login, refresh and server-side token exchange still require integration and verification.", color = Muted, fontSize = 11.sp)
                            }
                        }
                    }
                }
            }
        }
        // Keep a dedicated browser renderer alive outside the Scenes tab.
        if (browserAdded) {
            AndroidView(
                modifier = Modifier.size(width = 480.dp, height = 270.dp).offset(x = 2000.dp),
                factory = { viewContext ->
                    WebView(viewContext).apply {
                        browserCaptureWebView = this
                        setBackgroundColor(android.graphics.Color.BLACK)
                        settings.javaScriptEnabled = true
                        settings.domStorageEnabled = true
                        settings.loadsImagesAutomatically = true
                        settings.javaScriptCanOpenWindowsAutomatically = true
                        settings.mediaPlaybackRequiresUserGesture = false
                        settings.allowFileAccess = false
                        settings.allowContentAccess = false
                        settings.mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW
                        android.webkit.CookieManager.getInstance().setAcceptThirdPartyCookies(this, true)
                        webChromeClient = android.webkit.WebChromeClient()
                        webViewClient = object : WebViewClient() {
                            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean =
                                request.url.scheme != "https"
                            override fun onPageStarted(view: WebView, url: String, favicon: Bitmap?) {
                                browserPageReady = false
                            }
                            override fun onPageFinished(view: WebView, url: String) {
                                browserPageReady = url.startsWith("https://")
                            }
                        }
                        loadUrl(activeBrowserUrl)
                    }
                },
                update = { webView ->
                    if (webView.url != activeBrowserUrl) webView.loadUrl(activeBrowserUrl)
                }
            )
        }
    }

    DisposableEffect(browserAdded) {
        onDispose {
            browserCaptureWebView?.let { webView ->
                runCatching { webView.stopLoading() }
                runCatching { webView.destroy() }
            }
            browserCaptureWebView = null
        }
    }

    if (dialog == "new_scene") {
        AlertDialog(
            onDismissRequest = { dialog = "" },
            title = { Text("Create scene") },
            text = { OutlinedTextField(value = newSceneName, onValueChange = { newSceneName = it }, label = { Text("Scene name") }, singleLine = true) },
            confirmButton = {
                TextButton(onClick = {
                    val name = newSceneName.trim()
                    if (name.isNotEmpty() && name.length <= 40 && scenes.size < 20 && scenes.none { it.equals(name, ignoreCase = true) }) {
                        scenes.add(name)
                        val showSources = !name.lowercase().let { it.contains("starting") || it == "brb" || it.contains("break") }
                        sceneBrowserEnabled[name] = showSources
                        sceneScreenEnabled[name] = showSources
                        sceneBrowserUrls[name] = activeBrowserUrl
                        activeScene = name
                    }
                    dialog = ""
                }) { Text("Create") }
            },
            dismissButton = { TextButton(onClick = { dialog = "" }) { Text("Cancel") } }
        )
    } else if (dialog == "browser") {
        AlertDialog(
            onDismissRequest = { dialog = "" },
            title = { Text("Browser source") },
            text = {
                OutlinedTextField(
                    value = browserUrl,
                    onValueChange = { browserUrl = it.take(2048) },
                    label = { Text("HTTPS URL") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    val candidate = browserUrl.trim()
                    if (runCatching { Uri.parse(candidate).let { it.scheme == "https" && !it.host.isNullOrBlank() } }.getOrDefault(false)) {
                        browserUrl = candidate
                        sceneBrowserUrls[activeScene] = candidate
                        browserUrl = candidate
                        browserAdded = true
                        dialog = ""
                    } else {
                        dialog = "browser_invalid"
                    }
                }) { Text("ADD SOURCE") }
            },
            dismissButton = { TextButton(onClick = { dialog = "" }) { Text("CANCEL") } }
        )
    } else if (dialog == "browser_invalid") {
        AlertDialog(
            onDismissRequest = { dialog = "" },
            title = { Text("Invalid browser URL") },
            text = { Text("Enter a valid HTTPS website address.") },
            confirmButton = { TextButton(onClick = { dialog = "browser" }) { Text("OK") } }
        )
    } else if (dialog == "sources") {
        AlertDialog(
            onDismissRequest = { dialog = "" },
            title = { Text("Scene sources") },
            text = { Text("Source management is not enabled until the streaming and capture pipeline is implemented.") },
            confirmButton = { TextButton(onClick = { dialog = "" }) { Text("OK") } }
        )
    } else if (dialog == "stream_setup") {
        AlertDialog(
            onDismissRequest = { dialog = "" },
            title = { Text("RTMP stream connection") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Paste the complete RTMP/RTMPS server URL and stream key from your streaming platform. It is kept only in this screen and is not saved.", color = Muted, fontSize = 12.sp)
                    OutlinedTextField(
                        value = rtmpServerUrl,
                        onValueChange = { rtmpServerUrl = it.take(1024) },
                        label = { Text("Stream URL") },
                        placeholder = { Text("rtmp://a.rtmp.youtube.com/live2") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = rtmpStreamKey,
                        onValueChange = { rtmpStreamKey = it.take(512) },
                        label = { Text("Stream Key") },
                        placeholder = { Text("Paste YouTube stream key") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (streamStartMessage.isNotBlank()) Text(streamStartMessage, color = Accent, fontSize = 11.sp)
                    if (!screenCaptureActive) Text("First start Screen Capture, then return here to start the stream.", color = Muted, fontSize = 11.sp)
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val serverUrl = rtmpServerUrl.trim().trimEnd('/')
                    val streamKey = rtmpStreamKey.trim()
                    val validUrl = (serverUrl.startsWith("rtmp://", true) || serverUrl.startsWith("rtmps://", true)) &&
                        Uri.parse(serverUrl).host?.isNotBlank() == true
                    val endpoint = "$serverUrl/$streamKey"
                    if (!validUrl || streamKey.isBlank()) {
                        streamStartMessage = "Enter the Stream URL and Stream Key in their separate fields."
                    } else if (!screenCaptureActive) {
                        streamStartMessage = "Start Screen Capture first. Then open this again."
                    } else {
                        val streamIntent = Intent(context, ScreenCaptureService::class.java).apply {
                            action = ScreenCaptureService.ACTION_START_STREAM
                            putExtra(ScreenCaptureService.EXTRA_RTMP_ENDPOINT, endpoint)
                        }
                        runCatching {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) context.startForegroundService(streamIntent)
                            else context.startService(streamIntent)
                        }.onSuccess {
                            streamStartMessage = "Stream start requested. Waiting for platform connection confirmation."
                            streamStatus = "CONNECTING"
                            streamActive = true
                            rtmpStreamKey = ""
                            dialog = ""
                        }.onFailure {
                            streamStartMessage = "Could not send the stream request. Stop capture and try again."
                        }
                    }
                }) { Text("START STREAM") }
            },
            dismissButton = { TextButton(onClick = { dialog = ""; streamStartMessage = "" }) { Text("CANCEL") } }
        )
    }
}

@Composable private fun Section(text: String) {
    Text(text, color = Color.White, fontSize = 12.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.2.sp)
}

@Composable private fun PanelCard(content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxWidth().background(Panel, RoundedCornerShape(16.dp)).padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp), content = content)
}

@Composable private fun Choice(label: String, active: Boolean, onClick: () -> Unit) {
    OutlinedButton(onClick = onClick, colors = ButtonDefaults.outlinedButtonColors(containerColor = if (active) Color(0xFF3B2A1B) else Color.Transparent, contentColor = if (active) Accent else Color.White)) { Text(label) }
}

@Composable private fun SourceToggle(title: String, subtitle: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 7.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, color = Color.White, fontWeight = FontWeight.SemiBold)
            Text(subtitle, color = Muted, fontSize = 10.sp)
        }
        Switch(checked, onChange)
    }
}

@Composable private fun ActionTile(symbol: String, title: String, modifier: Modifier, onClick: () -> Unit) {
    Surface(onClick = onClick, modifier = modifier, color = Panel, shape = RoundedCornerShape(12.dp)) {
        Column(Modifier.padding(vertical = 16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(symbol, color = Accent, fontSize = 24.sp, fontWeight = FontWeight.Bold)
            Text(title, color = Color.White, fontSize = 10.sp)
        }
    }
}



private fun Context.findComponentActivity(): ComponentActivity? {
    var current: Context = this
    while (current is android.content.ContextWrapper) {
        if (current is ComponentActivity) return current
        current = current.baseContext
    }
    return current as? ComponentActivity
}

/**
 * YouTube authorization through Google Identity Services.
 * Access tokens are encrypted with Android Keystore by SecureTokenStore.
 * This is client-side authorization only; long-lived server access and refresh
 * token exchange require a separately hosted trusted backend.
 */
@Composable
private fun YouTubeAccountSection(context: Context) {
    val activity = context.findComponentActivity()
    var connected by remember(context) {
        mutableStateOf(SecureTokenStore.read(context, "google") != null)
    }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("") }

    val authorizationLauncher = androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.StartIntentSenderForResult()
    ) { result ->
        busy = false
        if (result.resultCode == android.app.Activity.RESULT_OK && activity != null) {
            runCatching {
                com.google.android.gms.auth.api.identity.Identity
                    .getAuthorizationClient(activity)
                    .getAuthorizationResultFromIntent(result.data)
            }.onSuccess { authorization ->
                val token = authorization.accessToken
                if (!token.isNullOrBlank() &&
                    SecureTokenStore.save(context, "google", token, null)
                ) {
                    connected = true
                    message = "YouTube access connected and stored securely on this device."
                } else {
                    connected = false
                    message = "Google did not return a usable access token. Please try again."
                }
            }.onFailure {
                connected = false
                message = "YouTube authorization was not completed. Please try again."
            }
        } else {
            message = "YouTube authorization was cancelled."
        }
    }

    Column(
        modifier = Modifier.fillMaxWidth()
            .background(Panel, RoundedCornerShape(16.dp)).padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("YOUTUBE ACCOUNT", color = Muted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
        Text(
            if (connected) "Google authorization is stored on this device."
            else "Connect a Google account to authorize YouTube access.",
            color = Color.White,
            fontWeight = FontWeight.SemiBold
        )
        if (!connected) {
            Button(
                onClick = {
                    val host = activity
                    if (host == null) {
                        message = "Unable to open Google authorization from this screen."
                    } else {
                        busy = true
                        message = "Opening Google account authorization…"
                        val request = com.google.android.gms.auth.api.identity.AuthorizationRequest
                            .builder()
                            .setRequestedScopes(
                                listOf(
                                    com.google.android.gms.common.api.Scope(
                                        "https://www.googleapis.com/auth/youtube.readonly"
                                    )
                                )
                            )
                            .build()
                        com.google.android.gms.auth.api.identity.Identity
                            .getAuthorizationClient(host)
                            .authorize(request)
                            .addOnSuccessListener { authorization ->
                                if (authorization.hasResolution()) {
                                    val pending = authorization.pendingIntent
                                    if (pending == null) {
                                        busy = false
                                        message = "Google authorization needs a resolution, but none was returned."
                                    } else {
                                        runCatching {
                                            androidx.activity.result.IntentSenderRequest.Builder(
                                                pending.intentSender
                                            ).build()
                                        }.onSuccess(authorizationLauncher::launch)
                                            .onFailure {
                                                busy = false
                                                message = "Could not open Google authorization."
                                            }
                                    }
                                } else {
                                    busy = false
                                    val token = authorization.accessToken
                                    if (!token.isNullOrBlank() &&
                                        SecureTokenStore.save(context, "google", token, null)
                                    ) {
                                        connected = true
                                        message = "YouTube access connected and stored securely on this device."
                                    } else {
                                        message = "Google did not return a usable access token."
                                    }
                                }
                            }
                            .addOnFailureListener {
                                busy = false
                                message = "Google authorization failed. Check Google Play services and try again."
                            }
                    }
                },
                enabled = !busy && activity != null,
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(containerColor = Accent)
            ) {
                Text(if (busy) "CONNECTING…" else "CONNECT YOUTUBE")
            }
        } else {
            OutlinedButton(
                onClick = {
                    val host = activity
                    if (host == null) {
                        message = "Unable to refresh Google authorization from this screen."
                    } else {
                        busy = true
                        message = "Refreshing YouTube access…"
                        val request = com.google.android.gms.auth.api.identity.AuthorizationRequest
                            .builder()
                            .setRequestedScopes(
                                listOf(
                                    com.google.android.gms.common.api.Scope(
                                        "https://www.googleapis.com/auth/youtube.readonly"
                                    )
                                )
                            )
                            .build()
                        com.google.android.gms.auth.api.identity.Identity
                            .getAuthorizationClient(host)
                            .authorize(request)
                            .addOnSuccessListener { authorization ->
                                if (authorization.hasResolution()) {
                                    val pending = authorization.pendingIntent
                                    if (pending == null) {
                                        busy = false
                                        message = "Google refresh needs approval, but no approval screen was returned."
                                    } else {
                                        runCatching {
                                            androidx.activity.result.IntentSenderRequest.Builder(
                                                pending.intentSender
                                            ).build()
                                        }.onSuccess(authorizationLauncher::launch)
                                            .onFailure {
                                                busy = false
                                                message = "Could not open Google refresh approval."
                                            }
                                    }
                                } else {
                                    busy = false
                                    val token = authorization.accessToken
                                    if (!token.isNullOrBlank() &&
                                        SecureTokenStore.save(context, "google", token, null)
                                    ) {
                                        connected = true
                                        message = "YouTube access refreshed and securely stored on this device."
                                    } else {
                                        message = "Google did not return a refreshed access token."
                                    }
                                }
                            }
                            .addOnFailureListener {
                                busy = false
                                message = "Google access refresh failed. Please try again."
                            }
                    }
                },
                enabled = !busy && activity != null,
                modifier = Modifier.fillMaxWidth()
            ) { Text(if (busy) "REFRESHING…" else "REFRESH YOUTUBE ACCESS") }
            OutlinedButton(
                onClick = {
                    connected = false
                    val cleared = SecureTokenStore.clear(context, "google")
                    message = if (cleared) {
                        "YouTube token cleared from this device."
                    } else {
                        "Could not clear the saved YouTube token."
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text("DISCONNECT YOUTUBE") }
        }
        if (message.isNotBlank()) Text(message, color = Muted, fontSize = 10.sp)
        Text(
            "Google grants a short-lived access token here. Automatic refresh and secure server-side authorization-code exchange are not enabled yet.",
            color = Muted,
            fontSize = 10.sp
        )
    }
}
