package com.example.intelfeed

import android.app.Application
import coil.ImageLoader
import coil.ImageLoaderFactory
import coil.disk.DiskCache
import coil.memory.MemoryCache
import com.example.intelfeed.data.local.AuthPreferences
import com.example.intelfeed.data.local.UserPreferences
import com.example.intelfeed.data.repository.IntelFeedRepository
import com.example.intelfeed.notifications.IntelNotificationHelper
import com.example.intelfeed.media.AudioPlayback
import com.example.intelfeed.ui.UiMessenger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.launch

/** Holds the process-wide singletons. There must be one repository per process: it owns the OkHttp client and the token-refresh lock, and the server rotates refresh tokens, so two instances refreshing at once would log the user out. That is why MainActivity does not build its own on a configuration change. */
class IntelFeedApplication : Application(), ImageLoaderFactory {

    // Set only by the non-exported notification target; MainActivity clears it on the main thread once the route is handled. Untrusted apps can launch MainActivity but cannot supply a route.
    internal var pendingNotificationRoute: IntelNotificationHelper.Route? = null

    val authPreferences: AuthPreferences by lazy { AuthPreferences(this) }
    val userPreferences: UserPreferences by lazy { UserPreferences(this) }
    val repository: IntelFeedRepository by lazy { IntelFeedRepository(authPreferences) }
    val messenger: UiMessenger by lazy { UiMessenger() }

    /** One client, so players share its connections. */
    val mediaHttpClient: okhttp3.OkHttpClient by lazy { repository.mediaHttpClient() }
    val audioPlayback: AudioPlayback by lazy { AudioPlayback(this, repository) }

    // Process-wide background work that must not be tied to a screen.
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** Finishes even if the screen or service that started it goes away. */
    fun launchInBackground(block: suspend () -> Unit) {
        appScope.launch { block() }
    }

    override fun onCreate() {
        super.onCreate()
        // Signing out stops what's playing.
        appScope.launch(Dispatchers.Main) {
            authPreferences.isLoggedIn.distinctUntilChanged().drop(1).collect { signedIn -> if (!signedIn) audioPlayback.stop() }
        }
        // Protect a session saved by an older version (plain-text tokens) without signing out.
        appScope.launch { runCatching { authPreferences.encryptStoredTokens() } }
        IntelNotificationHelper.createNotificationChannel(this)
        // The 15-minute background check runs only while someone is signed in with alerts on, so the app is not woken every 15 minutes with nothing to do.
        appScope.launch {
            combine(authPreferences.isLoggedIn, userPreferences.notificationsEnabled) { signedIn, alertsOn -> signedIn && alertsOn }
                .distinctUntilChanged()
                .collect { needed ->
                    if (needed) IntelNotificationHelper.schedulePeriodicSync(this@IntelFeedApplication)
                    else IntelNotificationHelper.cancelPeriodicSync(this@IntelFeedApplication)
                }
        }
        // The daily new-release check asks GitHub, not the server, so it runs signed in or not.
        appScope.launch {
            // An "update available" notice still in the tray after updating is stale.
            runCatching {
                IntelNotificationHelper.clearStaleUpdateNotification(
                    this@IntelFeedApplication, userPreferences.getNotifiedUpdateVersion(), BuildConfig.VERSION_NAME, BuildConfig.VERSION_CODE
                )
            }
            userPreferences.updateNoticesEnabled
                .collect { needed ->
                    if (needed) IntelNotificationHelper.scheduleUpdateCheck(this@IntelFeedApplication)
                    else IntelNotificationHelper.cancelUpdateCheck(this@IntelFeedApplication)
                }
        }
    }
    /** Coil's loader for article images; see IntelFeedRepository.imageHttpClient. */
    override fun newImageLoader(): ImageLoader = ImageLoader.Builder(this)
        .okHttpClient { repository.imageHttpClient() }
        .memoryCache {
            MemoryCache.Builder(this)
                .maxSizePercent(0.25)
                .build()
        }
        .diskCache {
            DiskCache.Builder()
                .directory(cacheDir.resolve("image_cache"))
                .maxSizeBytes(50L * 1024 * 1024)
                .build()
        }
        .crossfade(true)
        .build()
}
