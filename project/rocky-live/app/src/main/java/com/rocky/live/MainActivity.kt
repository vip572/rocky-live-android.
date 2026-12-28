package com.rocky.live

import android.net.Uri
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.content.Intent
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.projection.MediaProjection
import android.os.Handler
import android.os.Looper
import android.view.SurfaceView
import androidx.compose.ui.viewinterop.AndroidView
import kotlinx.coroutines.delay
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import android.os.Bundle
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
import android.content.Context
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
    private val allowedProviders = setOf("google", "kick")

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

private val Bg = Color(0xFF090D14)
private val Panel = Color(0xFF151C28)
private val Accent = Color(0xFFFF8A1F)
private val Muted = Color(0xFF9AA7B8)
private val destinations = listOf("YouTube Full Live", "YouTube Vertical Live", "Kick")

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { RockyLiveApp() }
    }
}

@Composable
fun RockyLiveApp() {
    var resolution by remember { mutableStateOf("720p") }
    var micOn by remember { mutableStateOf(false) }
    var screenCaptureOn by remember { mutableStateOf(false) }
    var shieldActive by remember { mutableStateOf(false) }
    var projectionIntent by remember { mutableStateOf<Intent?>(null) }
    var previewSurface by remember { mutableStateOf<SurfaceView?>(null) }
    var activeProjection by remember { mutableStateOf<MediaProjection?>(null) }
    var activeVirtualDisplay by remember { mutableStateOf<VirtualDisplay?>(null) }
    var dialog by remember { mutableStateOf("") }
    val context = androidx.compose.ui.platform.LocalContext.current
    val screenCaptureLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        screenCaptureOn = result.resultCode == android.app.Activity.RESULT_OK && result.data != null
        projectionIntent = if (screenCaptureOn) result.data else null
    }
    val micPermissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        micOn = granted
        if (!granted) dialog = "mic_denied"
    }
    val selected = remember { mutableStateListOf("YouTube Full Live") }
    var overlayInput by remember { mutableStateOf("") }
    var overlayText by remember { mutableStateOf("") }
    val scenes = remember { mutableStateListOf("Gameplay", "Starting Soon", "BRB") }
    val sceneOverlays = remember { mutableStateMapOf("Gameplay" to "", "Starting Soon" to "STREAM STARTING SOON", "BRB" to "BE RIGHT BACK") }
    var activeScene by remember { mutableStateOf("Gameplay") }
    var newSceneName by remember { mutableStateOf("") }
    var imageUri by remember { mutableStateOf<Uri?>(null) }
    var overlayBitmap by remember { mutableStateOf<Bitmap?>(null) }
    val imagePicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { imageUri = it }

    LaunchedEffect(imageUri) {
        val uri = imageUri
        overlayBitmap = if (uri == null) null else withContext(Dispatchers.IO) {
            runCatching {
                // Read image bounds first, then downsample large gallery images to reduce OOM risk.
                val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
                var sample = 1
                while (bounds.outWidth / sample > 1600 || bounds.outHeight / sample > 1600) {
                    sample *= 2
                }
                val options = BitmapFactory.Options().apply { inSampleSize = sample }
                context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, options) }
            }.getOrNull()
        }
    }

    LaunchedEffect(screenCaptureOn) {
        if (!screenCaptureOn) {
            activeVirtualDisplay?.release()
            activeVirtualDisplay = null
            activeProjection?.stop()
            activeProjection = null
        }
    }

    LaunchedEffect(projectionIntent, previewSurface) {
        val data = projectionIntent ?: return@LaunchedEffect
        val view = previewSurface ?: return@LaunchedEffect
        while (!view.holder.surface.isValid) delay(100)
        try {
            val manager = context.getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
            val projection = manager.getMediaProjection(android.app.Activity.RESULT_OK, data)
                ?: throw IllegalStateException("Screen capture could not be started")
            val callback = object : MediaProjection.Callback() {
                override fun onStop() {
                    activeVirtualDisplay?.release()
                    activeVirtualDisplay = null
                    activeProjection = null
                    screenCaptureOn = false
                }
            }
            projection.registerCallback(callback, Handler(Looper.getMainLooper()))
            val metrics = context.resources.displayMetrics
            val display = projection.createVirtualDisplay(
                "RockyLivePreview",
                metrics.widthPixels,
                metrics.heightPixels,
                metrics.densityDpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                view.holder.surface,
                null,
                Handler(Looper.getMainLooper())
            ) ?: throw IllegalStateException("Screen preview could not be created")
            activeProjection = projection
            activeVirtualDisplay = display
        } catch (_: SecurityException) {
            screenCaptureOn = false
            projectionIntent = null
            dialog = "capture_error"
        } catch (_: RuntimeException) {
            screenCaptureOn = false
            projectionIntent = null
            dialog = "capture_error"
        }
    }
    DisposableEffect(Unit) {
        onDispose {
            activeVirtualDisplay?.release()
            activeVirtualDisplay = null
            activeProjection?.stop()
            activeProjection = null
        }
    }

    MaterialTheme(colorScheme = darkColorScheme(primary = Accent, background = Bg, surface = Panel)) {
        Scaffold(containerColor = Bg) { padding ->
            LazyColumn(
                modifier = Modifier.fillMaxSize().padding(padding).padding(horizontal = 16.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
                contentPadding = PaddingValues(vertical = 18.dp)
            ) {
                item {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("ROCKY PLAYZ", color = Accent, fontSize = 12.sp, fontWeight = FontWeight.Black, letterSpacing = 2.sp)
                            Text("ROCKY LIVE", color = Color.White, fontSize = 26.sp, fontWeight = FontWeight.Black)
                            Text("MOBILE STREAMING STUDIO", color = Muted, fontSize = 10.sp, letterSpacing = 2.sp)
                        }
                        Surface(color = Color(0xFF202B39), shape = RoundedCornerShape(50)) {
                            Text("● PREVIEW", color = Muted, modifier = Modifier.padding(12.dp), fontSize = 11.sp)
                        }
                    }
                }
                item {
                    PanelCard {
                        Text("STREAM PREVIEW", color = Muted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(12.dp))
                        Box(
                            Modifier.fillMaxWidth().aspectRatio(if (selected.contains("YouTube Vertical Live")) 9f / 16f else 16f / 9f)
                                .background(Color(0xFF070A0F), RoundedCornerShape(12.dp)),
                            contentAlignment = Alignment.Center
                        ) {
                            if (screenCaptureOn) {
                                AndroidView(
                                    factory = { ctx -> SurfaceView(ctx).also { previewSurface = it } },
                                    update = { previewSurface = it },
                                    modifier = Modifier.fillMaxSize()
                                )
                                if (!shieldActive && overlayBitmap != null) {
                                    Image(bitmap = overlayBitmap!!.asImageBitmap(), contentDescription = "Stream image overlay", contentScale = ContentScale.Fit, modifier = Modifier.align(Alignment.TopEnd).fillMaxWidth(0.38f).padding(10.dp))
                                }
                                if (overlayText.isNotBlank() && !shieldActive) {
                                    Text(overlayText, color = Accent, modifier = Modifier.align(Alignment.BottomCenter).padding(8.dp))
                                }
                                if (shieldActive) {
                                    Box(Modifier.fillMaxSize().background(Color(0xFF05070B)), contentAlignment = Alignment.Center) {
                                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                            Icon(Icons.Default.Shield, null, tint = Accent, modifier = Modifier.size(48.dp))
                                            Spacer(Modifier.height(10.dp))
                                            Text("ROCKY LIVE PRIVACY SHIELD", color = Color.White, fontWeight = FontWeight.Black)
                                            Text("Stream privacy cover is ON", color = Muted, fontSize = 11.sp)
                                        }
                                    }
                                }
                            } else {
                                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                    Icon(Icons.Default.Videocam, null, tint = Accent, modifier = Modifier.size(38.dp))
                                    Text("SCREEN PREVIEW", color = Color.White, fontWeight = FontWeight.Bold)
                                    Text("Enable Screen capture to show your display", color = Muted, fontSize = 11.sp)
                                }
                            }
                        }
                    }
                }
                item {
                    Section("MULTI-PLATFORM DESTINATIONS")
                    PanelCard {
                        destinations.forEach { destination ->
                            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.weight(1f)) {
                                    Text(destination, color = Color.White, fontWeight = FontWeight.SemiBold)
                                    Text(if (destination.contains("Vertical")) "Vertical 9:16 format" else if (destination == "Kick") "Kick destination" else "Horizontal 16:9 format", color = Muted, fontSize = 11.sp)
                                }
                                Checkbox(selected.contains(destination), { checked ->
                                    if (checked && !selected.contains(destination)) selected.add(destination)
                                    if (!checked) selected.remove(destination)
                                })
                            }
                        }
                        Text("Selected: ${selected.size} destination(s)", color = Accent, fontSize = 11.sp)
                    }
                }
                item {
                    Section("STREAM SETTINGS")
                    PanelCard {
                        Text("Resolution", color = Muted, fontSize = 12.sp)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Choice("720p", resolution == "720p") { resolution = "720p" }
                            Choice("1080p", resolution == "1080p") { resolution = "1080p" }
                        }
                        Text("Account connection and broadcast engine are not configured yet.", color = Muted, fontSize = 11.sp)
                    }
                }
                item {
                    Section("SOURCES & AUDIO")
                    PanelCard {
                        SourceToggle("Screen capture", if (screenCaptureOn) "Android permission granted" else "Tap to request screen-sharing permission", screenCaptureOn) {
                            if (!it) screenCaptureOn = false else {
                                val manager = context.getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
                                screenCaptureLauncher.launch(manager.createScreenCaptureIntent())
                            }
                        }
                        HorizontalDivider(color = Color(0xFF293548))
                        SourceToggle("Microphone", if (micOn) "Permission granted; audio capture not connected yet" else "Required audio input", micOn) {
                            if (!it) micOn = false else {
                                if (context.checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) micOn = true
                                else micPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
                            }
                        }
                        HorizontalDivider(color = Color(0xFF293548))
                        SourceToggle("Game audio", "Android 10+; capture-permitted apps only", false) { dialog = "audio" }
                    }
                }
                item {
                    Section("SCENES")
                    PanelCard {
                        Text("Switch scene", color = Muted, fontSize = 11.sp)
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                            scenes.forEach { scene ->
                                Choice(scene, activeScene == scene) {
                                    activeScene = scene
                                    overlayText = sceneOverlays[scene].orEmpty()
                                }
                            }
                        }
                        Text("Active scene: $activeScene", color = Accent, fontSize = 11.sp)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            OutlinedButton(onClick = { newSceneName = ""; dialog = "new_scene" }, modifier = Modifier.weight(1f)) {
                                Icon(Icons.Default.Add, null)
                                Spacer(Modifier.width(4.dp))
                                Text("Create scene")
                            }
                            OutlinedButton(
                                onClick = {
                                    if (scenes.size > 1) {
                                        scenes.remove(activeScene)
                                        sceneOverlays.remove(activeScene)
                                        activeScene = scenes.first()
                                        overlayText = sceneOverlays[activeScene].orEmpty()
                                        overlayInput = overlayText
                                    }
                                },
                                enabled = scenes.size > 1,
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(Icons.Default.DeleteOutline, null)
                                Spacer(Modifier.width(4.dp))
                                Text("Delete active")
                            }
                        }
                    }
                }
                item {
                    Section("SCENES & OVERLAYS")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        ActionTile("＋", "Add source", Modifier.weight(1f)) { dialog = "source" }
                        ActionTile("T", "Text overlay", Modifier.weight(1f)) { dialog = "text" }
                        ActionTile("▧", "Image overlay", Modifier.weight(1f)) { imagePicker.launch("image/*") }
                    }
                    if (imageUri != null) Text(if (overlayBitmap != null) "Image overlay is visible in preview." else "Loading image overlay...", color = Accent, fontSize = 11.sp)
                }
                item {
                    Section("LIVE CONTROLS")
                    OutlinedButton(onClick = { shieldActive = !shieldActive }, modifier = Modifier.fillMaxWidth().height(48.dp),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = if (shieldActive) Accent else Color.White)) {
                        Icon(Icons.Default.Shield, null)
                        Spacer(Modifier.width(8.dp))
                        Text(if (shieldActive) "TURN OFF PRIVACY SHIELD" else "TURN ON PRIVACY SHIELD")
                    }
                    Text(if (shieldActive) "Privacy cover is active in the preview." else "Shield covers the preview with a privacy screen.", color = Muted, fontSize = 10.sp)
                }
                item {
                    Button(onClick = { dialog = "stream" }, modifier = Modifier.fillMaxWidth().height(54.dp), colors = ButtonDefaults.buttonColors(containerColor = Accent)) {
                        Icon(Icons.Default.Podcasts, null)
                        Spacer(Modifier.width(8.dp))
                        Text("STREAM SETUP", fontWeight = FontWeight.Black)
                    }
                    Text("Screen preview is local. Live transmission still needs the streaming engine and account authorization.", color = Muted, fontSize = 10.sp, modifier = Modifier.fillMaxWidth().padding(top = 8.dp))
                }
            }
        }
    }

    when (dialog) {
        "source" -> AlertDialog(
            onDismissRequest = { dialog = "" },
            title = { Text("Add source") },
            text = { Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("Screen capture", "Microphone", "Image").forEach { source ->
                    OutlinedButton(onClick = {
                        when (source) {
                            "Screen capture" -> {
                                dialog = ""
                                val manager = context.getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
                                screenCaptureLauncher.launch(manager.createScreenCaptureIntent())
                            }
                            "Microphone" -> {
                                dialog = ""
                                if (context.checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) micOn = true
                                else micPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
                            }
                            "Image" -> { dialog = ""; imagePicker.launch("image/*") }
                        }
                    }, modifier = Modifier.fillMaxWidth()) { Text(source) }
                }
            } },
            confirmButton = { TextButton(onClick = { dialog = "" }) { Text("Close") } }
        )
        "new_scene" -> AlertDialog(
            onDismissRequest = { dialog = "" },
            title = { Text("Create scene") },
            text = {
                OutlinedTextField(
                    value = newSceneName,
                    onValueChange = { newSceneName = it },
                    label = { Text("Scene name") },
                    singleLine = true
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    val name = newSceneName.trim()
                    if (name.isNotEmpty() && scenes.none { it.equals(name, ignoreCase = true) }) {
                        scenes.add(name)
                        sceneOverlays[name] = ""
                        activeScene = name
                        overlayText = ""
                        overlayInput = ""
                    }
                    dialog = ""
                }) { Text("Create") }
            },
            dismissButton = { TextButton(onClick = { dialog = "" }) { Text("Cancel") } }
        )
        "text" -> AlertDialog(
            onDismissRequest = { dialog = "" },
            title = { Text("Text overlay") },
            text = { OutlinedTextField(overlayInput, { overlayInput = it }, label = { Text("Overlay text") }) },
            confirmButton = { TextButton(onClick = { overlayText = overlayInput; sceneOverlays[activeScene] = overlayInput; dialog = "" }) { Text("Add to preview") } },
            dismissButton = { TextButton(onClick = { dialog = "" }) { Text("Cancel") } }
        )
        "capture_error" -> AlertDialog(
            onDismissRequest = { dialog = "" },
            title = { Text("Screen capture unavailable") },
            text = { Text("Android could not start screen capture. Please try again and approve the system permission prompt.") },
            confirmButton = { TextButton(onClick = { dialog = "" }) { Text("OK") } }
        )
        "audio", "mic_denied" -> AlertDialog(
            onDismissRequest = { dialog = "" },
            title = { Text(if (dialog == "audio") "Game audio support" else "Microphone permission needed") },
            text = { Text(if (dialog == "audio") "Game audio capture requires Android 10+ and a game that allows playback capture. Audio mixing and stream output are not connected in this build." else "Allow microphone access in Android app settings to enable this source.") },
            confirmButton = { TextButton(onClick = { dialog = "" }) { Text("OK") } }
        )
        "stream" -> AlertDialog(
            onDismissRequest = { dialog = "" },
            title = { Text("Streaming not connected") },
            text = { Text("You can choose YouTube horizontal, YouTube vertical and Kick in this preview UI. Actual broadcasting needs a compliant streaming engine and platform setup.") },
            confirmButton = { TextButton(onClick = { dialog = "" }) { Text("OK") } }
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
