package com.example.intelfeed

import android.os.Build
import android.os.SystemClock
import android.view.View
import android.view.ViewTreeObserver
import com.example.intelfeed.theme.ThemeEngine
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.createSavedStateHandle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.example.intelfeed.data.model.EntityType
import com.example.intelfeed.notifications.IntelNotificationHelper
import com.example.intelfeed.theme.IntelFeedTheme
import com.example.intelfeed.ui.IntelFeedViewModel
import com.example.intelfeed.ui.entity.EntityRef
import com.example.intelfeed.util.InAppLinks
import com.example.intelfeed.util.ShareIntentSanitizer

class MainActivity : ComponentActivity() {

    // A web link shared to IntelFeed from another app, waiting for the user to confirm adding it.
    private var pendingSharedUrl by mutableStateOf<String?>(null)

    // Where a tapped notification should go, handled once the session is ready. Set from onCreate (app started by the tap) and onNewIntent (app already open).
    private var pendingRoute by mutableStateOf<IntelNotificationHelper.Route?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Not after a configuration change or process restore: the same tap would be handled again. A link still waiting for "Add article" comes back from the saved state instead, so rotating the screen keeps the dialog and the link.
        if (savedInstanceState == null) {
            handleShareIntent(intent)
        } else {
            pendingSharedUrl = savedInstanceState.getString(STATE_SHARED_URL)
        }
        takeNotificationRoute()

        val app = application as IntelFeedApplication
        enableEdgeToEdge()
        holdSplashUntilThemeRestored()
        setContent {
            val viewModel: IntelFeedViewModel = viewModel {
                IntelFeedViewModel(app.repository, app.userPreferences, app.messenger, createSavedStateHandle())
            }
            val uiState by viewModel.uiState.collectAsStateWithLifecycle()
            val appLanguage by app.userPreferences.appLanguage.collectAsStateWithLifecycle(initialValue = "system")
            val currentStrings = androidx.compose.runtime.remember(appLanguage) {
                com.example.intelfeed.ui.i18n.AppStrings.forLanguage(appLanguage)
            }

            val route = pendingRoute
            LaunchedEffect(route, uiState.isLoggedIn) {
                if (route != null && uiState.isLoggedIn) {
                    pendingRoute = null
                    if (app.pendingNotificationRoute === route) app.pendingNotificationRoute = null
                    when (route) {
                        is IntelNotificationHelper.Route.Entry -> viewModel.openEntry(route.id)
                        is IntelNotificationHelper.Route.Thread -> viewModel.openThread(route.slug, route.title)
                        is IntelNotificationHelper.Route.Campaign -> viewModel.openEntity(EntityRef(EntityType.CAMPAIGN, route.id, route.name ?: "Campaign"))
                        IntelNotificationHelper.Route.Ransomware -> {
                            // The tracker is a Workbench section, shown under the home route: leave whatever article or profile was open.
                            while (viewModel.backStack.size > 1) viewModel.backStack.removeAt(viewModel.backStack.lastIndex)
                            // setAppTab closes an open section when Workbench is already the tab, so it is only called to switch.
                            if (uiState.currentTab != com.example.intelfeed.ui.AppTab.WORKBENCH) viewModel.setAppTab(com.example.intelfeed.ui.AppTab.WORKBENCH)
                            viewModel.openWorkbenchSection(com.example.intelfeed.ui.WorkbenchTab.RANSOMWARE)
                        }
                    }
                }
            }

            // Android 13+ remembers a splash theme for the next launch: light when the user's theme is light.
            val lightTheme = ThemeEngine.isLightTheme
            LaunchedEffect(lightTheme) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    splashScreen.setSplashScreenTheme(if (lightTheme) R.style.Theme_IntelFeed_Light else R.style.Theme_IntelFeed)
                }
            }

            IntelFeedTheme {
                androidx.compose.runtime.CompositionLocalProvider(com.example.intelfeed.ui.i18n.LocalStrings provides currentStrings) {
                    Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                        MainNavigation(viewModel = viewModel, app = app)

                    val sharedUrl = pendingSharedUrl
                    // A link to an article on the signed-in IntelFeed server (…/?entry=<id>) opens that article instead of offering to add the page as a new one.
                    val sharedEntryId = sharedUrl?.let { InAppLinks.entryId(it, uiState.serverUrl) }
                    LaunchedEffect(sharedEntryId, uiState.isLoggedIn) {
                        if (sharedEntryId != null && uiState.isLoggedIn) {
                            pendingSharedUrl = null
                            viewModel.openEntry(sharedEntryId)
                        }
                    }
                    if (sharedUrl != null && sharedEntryId == null && uiState.isLoggedIn) {
                        AlertDialog(
                            onDismissRequest = { pendingSharedUrl = null },
                            title = { Text("Add to IntelFeed?") },
                            text = { Text("IntelFeed will fetch this page, add it as an article and run its intelligence extraction.\n\n$sharedUrl") },
                            confirmButton = {
                                TextButton(onClick = {
                                    pendingSharedUrl = null
                                    viewModel.ingestSharedUrl(sharedUrl)
                                }) { Text("Add article") }
                            },
                            dismissButton = { TextButton(onClick = { pendingSharedUrl = null }) { Text("Cancel") } }
                        )
                    }
                }
                }
            }
        }
    }

    /** Keeps the system splash on screen until the saved theme is restored (a quick local read), at most [SPLASH_HOLD_MS], so the app's first frame, the launch screen, is drawn in the user's theme colors. */
    private fun holdSplashUntilThemeRestored() {
        val content = findViewById<View>(android.R.id.content)
        val started = SystemClock.uptimeMillis()
        content.viewTreeObserver.addOnPreDrawListener(object : ViewTreeObserver.OnPreDrawListener {
            override fun onPreDraw(): Boolean {
                val ready = ThemeEngine.cacheRestored || SystemClock.uptimeMillis() - started > SPLASH_HOLD_MS
                if (ready) content.viewTreeObserver.removeOnPreDrawListener(this)
                return ready
            }
        })
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        pendingSharedUrl?.let { outState.putString(STATE_SHARED_URL, it) }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleShareIntent(intent)
        takeNotificationRoute()
    }

    // The route stays in the application until it's handled, so a tap waiting for sign-in survives the activity being re-created (e.g. rotating the sign-in screen).
    private fun takeNotificationRoute() {
        val app = application as IntelFeedApplication
        app.pendingNotificationRoute?.let { pendingRoute = it }
    }

    /** Picks the first safe http(s) link out of text shared from another app (browsers often add a title). */
    private fun handleShareIntent(intent: Intent?) {
        val safeUrl = ShareIntentSanitizer.extractSafeUrl(intent)
        if (safeUrl != null) {
            pendingSharedUrl = safeUrl
        }
        // Consume share extras so configuration changes or activity replays don't re-trigger
        intent?.removeExtra(Intent.EXTRA_TEXT)
        intent?.removeExtra(Intent.EXTRA_STREAM)
    }

    private companion object {
        // The shared link (already validated by ShareIntentSanitizer) waiting for confirmation.
        const val STATE_SHARED_URL = "pending_shared_url"
        // Longest the splash waits for the saved theme before drawing anyway.
        const val SPLASH_HOLD_MS = 1500L
    }
}
