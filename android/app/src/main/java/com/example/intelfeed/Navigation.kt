package com.example.intelfeed

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Inbox
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.HorizontalDivider
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.text.font.FontWeight
import com.example.intelfeed.theme.SlateDark700
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.unit.dp
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.navigation3.rememberViewModelStoreNavEntryDecorator
import androidx.navigation3.runtime.NavEntry
import androidx.navigation3.runtime.rememberSaveableStateHolderNavEntryDecorator
import androidx.navigation3.ui.NavDisplay
import com.example.intelfeed.theme.CyberBlue
import com.example.intelfeed.theme.SlateDark800
import com.example.intelfeed.theme.SlateDark900
import com.example.intelfeed.theme.TextMuted
import com.example.intelfeed.theme.TextPrimary
import com.example.intelfeed.ui.AppTab
import com.example.intelfeed.ui.i18n.AppStrings
import com.example.intelfeed.ui.i18n.LocalStrings
import com.example.intelfeed.ui.IntelFeedUiState
import com.example.intelfeed.ui.IntelFeedViewModel
import com.example.intelfeed.ui.entity.EntityViewModel
import com.example.intelfeed.ui.navigation.Route
import com.example.intelfeed.ui.screens.EntityProfileScreen
import com.example.intelfeed.ui.screens.EntryReaderScreen
import com.example.intelfeed.ui.screens.FeedScreen
import com.example.intelfeed.ui.screens.LoginScreen
import com.example.intelfeed.ui.screens.SearchScreen
import com.example.intelfeed.ui.screens.RequirementsScreen
import com.example.intelfeed.ui.screens.RequirementsViewModel
import com.example.intelfeed.ui.screens.SettingsScreen
import com.example.intelfeed.ui.screens.ThreadScreen
import com.example.intelfeed.ui.screens.WorkbenchScreen
import com.example.intelfeed.ui.thread.ThreadViewModel
import kotlinx.coroutines.launch

/** The app-wide snackbar host. Screens pass it to their Scaffold so messages appear above their bars. */
val LocalSnackbarHostState = staticCompositionLocalOf { SnackbarHostState() }

@Composable
fun MainNavigation(
    viewModel: IntelFeedViewModel,
    app: IntelFeedApplication,
    modifier: Modifier = Modifier
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()

    // Shows messages posted by any ViewModel. A new message replaces the current one.
    LaunchedEffect(Unit) {
        app.messenger.messages.collect { message ->
            scope.launch {
                snackbarHostState.currentSnackbarData?.dismiss()
                val result = snackbarHostState.showSnackbar(
                    message = message.text,
                    actionLabel = message.actionLabel,
                    withDismissAction = message.actionLabel != null,
                    duration = if (message.actionLabel != null) SnackbarDuration.Long else SnackbarDuration.Short
                )
                if (result == SnackbarResult.ActionPerformed) message.onAction?.invoke()
            }
        }
    }

    val intelNavigation = remember(viewModel) {
        com.example.intelfeed.ui.components.IntelNavigation(
            searchQuery = { query -> viewModel.searchQuery(query) },
            openRequirements = { viewModel.openRequirements() }
        )
    }
    CompositionLocalProvider(
        LocalSnackbarHostState provides snackbarHostState,
        com.example.intelfeed.ui.components.LocalIntelNavigation provides intelNavigation
    ) {
        when {
            // The launch screen until the stored session has been read, instead of flashing the login screen.
            !uiState.sessionChecked -> com.example.intelfeed.ui.components.LaunchScreen(modifier)
            !uiState.isLoggedIn -> LoginScreen(
                uiState = uiState,
                onLogin = { serverUrl, username, password -> viewModel.login(serverUrl, username, password) }
            )
            else -> NavDisplay(
                backStack = viewModel.backStack,
                onBack = { viewModel.goBack() },
                modifier = modifier.fillMaxSize().background(SlateDark900),
                // Gives every back-stack entry its own saved state and ViewModelStore, so two open articles (or profiles) each keep their own ViewModel.
                entryDecorators = listOf(
                    rememberSaveableStateHolderNavEntryDecorator(),
                    rememberViewModelStoreNavEntryDecorator()
                ),
                entryProvider = { route ->
                    when (route) {
                        Route.Home -> NavEntry(route) { HomeShell(viewModel, uiState) }
                        is Route.Reader -> NavEntry(route) {
                            // Next/previous walk the list the article was opened from; the feed list is read live so paging keeps it going.
                            val siblings = route.contextIds
                                ?: uiState.entries.filterNot { it.isThread }.map { it.id }
                            EntryReaderScreen(
                                app = app,
                                entryId = route.entryId,
                                siblingIds = siblings,
                                onBack = { viewModel.goBack() },
                                onNearListEnd = { viewModel.loadMoreEntries() },
                                onSettledEntry = { id -> viewModel.setFeedFocus(id) },
                                onSearchTag = { tag -> viewModel.searchTag(tag) },
                                onSearchKeyword = { keyword -> viewModel.searchKeyword(keyword) },
                                onSearchQuery = { query -> viewModel.searchQuery(query) },
                                onOpenEntry = { id -> viewModel.openEntry(id) },
                                onOpenEntity = { ref -> viewModel.openEntity(ref) },
                                onOpenThread = { slug, title -> viewModel.openThread(slug, title) }
                            )
                        }
                        is Route.Entity -> NavEntry(route) {
                            val entityVm = viewModel(key = "${route.type.key}:${route.idOrName}") {
                                EntityViewModel(route.type, route.idOrName, route.name, app.repository, app.messenger)
                            }
                            EntityProfileScreen(
                                viewModel = entityVm,
                                type = route.type,
                                fallbackTitle = route.name ?: route.idOrName,
                                serverUrl = uiState.serverUrl,
                                onBack = { viewModel.goBack() },
                                onOpenEntry = { id, context -> viewModel.openEntry(id, context) },
                                onOpenEntity = { ref -> viewModel.openEntity(ref) },
                                onOpenThread = { slug, title -> viewModel.openThread(slug, title) }
                            )
                        }
                        is Route.Thread -> NavEntry(route) {
                            val threadVm = viewModel(key = route.slug) {
                                ThreadViewModel(route.slug, app.repository, app.messenger)
                            }
                            ThreadScreen(
                                viewModel = threadVm,
                                fallbackTitle = route.title,
                                onBack = { viewModel.goBack() },
                                onOpenEntry = { id, context -> viewModel.openEntry(id, context) },
                                onOpenEntity = { type, id, name -> viewModel.openEntity(type.key, id, name) },
                                onOpenThread = { slug, title -> viewModel.openThread(slug, title) },
                                onSearchTag = { tag -> viewModel.searchTag(tag) }
                            )
                        }
                        Route.Requirements -> NavEntry(route) {
                            val requirementsVm = viewModel { RequirementsViewModel(app.repository) }
                            RequirementsScreen(
                                viewModel = requirementsVm,
                                onBack = { viewModel.goBack() },
                                onOpenEntry = { id, context -> viewModel.openEntry(id, context) },
                                onSearchKeyword = { keyword -> viewModel.searchKeyword(keyword) }
                            )
                        }
                        Route.Settings -> NavEntry(route) {
                            SettingsScreen(
                                uiState = uiState,
                                repository = app.repository,
                                userPreferences = app.userPreferences,
                                onBack = { viewModel.goBack() },
                                onClearRecentSearches = { viewModel.clearRecentSearches() },
                                onSelectTheme = { theme -> viewModel.selectTheme(theme) },
                                onUseDefaultTheme = { viewModel.useDefaultTheme() },
                                onRefreshThemes = { viewModel.refreshThemes() },
                                onLogout = {
                                    // Alerts name this account's articles; a tap after signing in as someone else would open an article they may not have.
                                    androidx.core.app.NotificationManagerCompat.from(app).cancelAll()
                                    viewModel.logout()
                                }
                            )
                        }

                    }
                }
            )
        }
    }
}

/** The tabbed home screen: Reading, Workbench and Search share one bottom navigation bar (a side rail in landscape), like the desktop app's Reading/Workbench switch plus its search. */
@Composable
private fun HomeShell(viewModel: IntelFeedViewModel, uiState: IntelFeedUiState) {
    val tabStates = rememberSaveableStateHolder()
    // Back on Workbench/Search returns to Reading; back while selecting clears the selection.
    BackHandler(enabled = uiState.currentTab != AppTab.FEED || uiState.isSelecting) { viewModel.goBack() }

    // A phone in landscape is only ~400 dp tall: the bottom bar plus each tab's top bar would leave about a sixth of the screen for the list. Short windows get a side rail instead.
    val shortWindow = isShortWindow()
    val showRail = shortWindow && !uiState.isSelecting
    val railInsets = WindowInsets.safeDrawing.only(WindowInsetsSides.Vertical + WindowInsetsSides.Start)
    val strings = LocalStrings.current
    Row(Modifier.fillMaxSize().background(SlateDark900)) {
    if (showRail) {
        NavigationRail(containerColor = SlateDark800, contentColor = TextPrimary, windowInsets = railInsets) {
            Spacer(Modifier.weight(1f))
            AppTab.entries.forEach { tab ->
                val (label, icon) = tab.presentation(strings)
                NavigationRailItem(
                    selected = uiState.currentTab == tab,
                    onClick = { viewModel.setAppTab(tab) },
                    icon = { Icon(icon, contentDescription = null) },
                    label = { Text(label) },
                    colors = NavigationRailItemDefaults.colors(
                        selectedIconColor = CyberBlue,
                        selectedTextColor = TextPrimary,
                        unselectedIconColor = TextMuted,
                        unselectedTextColor = TextMuted,
                        indicatorColor = CyberBlue.copy(alpha = 0.18f)
                    )
                )
            }
            Spacer(Modifier.weight(1f))
        }
    }
    Scaffold(
        // The rail already covers the start-side insets (e.g. a camera cutout in landscape).
        modifier = Modifier.weight(1f).then(
            if (showRail) Modifier.consumeWindowInsets(WindowInsets.safeDrawing.only(WindowInsetsSides.Start)) else Modifier
        ),
        bottomBar = {
            if (!uiState.isSelecting && !shortWindow) {
                Column {
                    HorizontalDivider(color = SlateDark700)
                    NavigationBar(containerColor = SlateDark800, contentColor = TextPrimary) {
                        AppTab.entries.forEach { tab ->
                            val (label, icon) = tab.presentation(strings)
                            TabItem(uiState.currentTab == tab, label, icon) { viewModel.setAppTab(tab) }
                        }
                    }
                }
            }
        },
        snackbarHost = { SnackbarHost(LocalSnackbarHostState.current) },
        containerColor = SlateDark900
    ) { innerPadding ->
        // Each tab has its own Scaffold. Apply and consume this one's padding so tab content ends above the bottom bar instead of underneath it.
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
        ) {
            // Each tab keeps its own saved state (scroll positions, open dialogs) while another tab is shown; switching Reading → Search → Reading returns to the same place in the feed.
            tabStates.SaveableStateProvider(uiState.currentTab.name) {
                when (uiState.currentTab) {
                    AppTab.FEED -> FeedScreen(uiState = uiState, viewModel = viewModel)
                    AppTab.WORKBENCH -> WorkbenchScreen(uiState = uiState, viewModel = viewModel)
                    AppTab.SEARCH -> SearchScreen(uiState = uiState, viewModel = viewModel)
                }
            }
        }
    }
    }
}

/** Label and icon for a home tab, shared by the bottom bar and the side rail. */
private fun AppTab.presentation(strings: AppStrings): Pair<String, ImageVector> = when (this) {
    AppTab.FEED -> strings.navReading to Icons.Default.Inbox
    AppTab.WORKBENCH -> strings.navWorkbench to Icons.Default.Shield
    AppTab.SEARCH -> strings.navSearch to Icons.Default.Search
}

/** True when the window is under 480 dp tall (Material's compact height), e.g. a phone in landscape. */
@Composable
private fun isShortWindow(): Boolean {
    val heightPx = LocalWindowInfo.current.containerSize.height
    return heightPx > 0 && with(LocalDensity.current) { heightPx.toDp() } < 480.dp
}

@Composable
private fun androidx.compose.foundation.layout.RowScope.TabItem(
    selected: Boolean,
    label: String,
    icon: ImageVector,
    onClick: () -> Unit
) {
    NavigationBarItem(
        selected = selected,
        onClick = onClick,
        icon = { Icon(icon, contentDescription = null) },
        label = { Text(label, fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium) },
        colors = NavigationBarItemDefaults.colors(
            selectedIconColor = CyberBlue,
            selectedTextColor = TextPrimary,
            unselectedIconColor = TextMuted,
            unselectedTextColor = TextMuted,
            indicatorColor = CyberBlue.copy(alpha = 0.18f)
        )
    )
}
