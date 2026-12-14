package com.example.intelfeed.ui.screens

import androidx.compose.material.icons.filled.Warning
import com.example.intelfeed.ui.workbench.WATCHING_BADGE
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.material3.HorizontalDivider
import com.example.intelfeed.theme.CyberGreen
import com.example.intelfeed.ui.workbench.WorkbenchHub
import com.example.intelfeed.ui.SearchScope
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import com.example.intelfeed.ui.workbench.displayName
import com.example.intelfeed.theme.CyberBlue
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import kotlinx.coroutines.launch
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.intelfeed.theme.SlateDark700
import com.example.intelfeed.theme.SlateDark800
import com.example.intelfeed.theme.SlateDark900
import com.example.intelfeed.theme.TextMuted
import com.example.intelfeed.theme.TextPrimary
import com.example.intelfeed.theme.TextSecondary
import com.example.intelfeed.ui.IntelFeedUiState
import com.example.intelfeed.ui.IntelFeedViewModel
import com.example.intelfeed.ui.WorkbenchTab
import com.example.intelfeed.ui.i18n.tr
import com.example.intelfeed.ui.workbench.AttackMatrixView
import com.example.intelfeed.ui.workbench.HuntPackSheet
import com.example.intelfeed.ui.entity.RelationshipEvidenceSheet
import com.example.intelfeed.ui.workbench.ReviewCard
import com.example.intelfeed.ui.workbench.ReportCard
import com.example.intelfeed.ui.workbench.ReportSheet
import com.example.intelfeed.ui.workbench.TelemetryNoteCard
import com.example.intelfeed.ui.workbench.UserNoteCard
import com.example.intelfeed.ui.workbench.ThreatCard
import com.example.intelfeed.ui.workbench.WorkbenchQueryBar
import com.example.intelfeed.ui.workbench.loadWorkbenchFilters
import com.example.intelfeed.ui.workbench.WorkbenchRow
import com.example.intelfeed.data.model.EntityType
import com.example.intelfeed.ui.entity.EntityRef
import androidx.compose.runtime.key
import androidx.compose.material3.TextButton
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.example.intelfeed.ui.components.EmptyState
import com.example.intelfeed.ui.components.ErrorState
import com.example.intelfeed.ui.components.InlineLoading
import com.example.intelfeed.ui.components.LoadingBox
import com.example.intelfeed.ui.components.color
import com.example.intelfeed.ui.entity.WorkbenchItem
import java.text.NumberFormat

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WorkbenchScreen(uiState: IntelFeedUiState, viewModel: IntelFeedViewModel, modifier: Modifier = Modifier) {
    val focusManager = LocalFocusManager.current
    val scope = rememberCoroutineScope()
    if (!uiState.workbenchSectionOpen) {
        WorkbenchHub(
            isAdmin = uiState.isAdmin,
            onOpen = { focusManager.clearFocus(); viewModel.openWorkbenchSection(it) },
            onRequirements = viewModel::openRequirements,
            onSearchEverything = { viewModel.searchQuery(it, SearchScope.EVERYTHING) }
        )
        return
    }
    val tab = uiState.selectedWorkbenchTab
    val accent = tab.type?.color() ?: CyberBlue
    val query = uiState.workbenchQuery
    val listState = key(tab, query) { rememberLazyListState() }
    var evidenceId by rememberSaveable(tab) { mutableStateOf<String?>(null) }
    var selectedReport by rememberSaveable(tab) { mutableStateOf<String?>(null) }
    var selectedHunt by rememberSaveable(tab) { mutableStateOf<String?>(null) }
    var busyThreats by remember { mutableStateOf(emptySet<String>()) }

    var showCreateCampaignDialog by remember { mutableStateOf(false) }

    val nearEnd by remember(listState) {
        derivedStateOf {
            val total = listState.layoutInfo.totalItemsCount
            val last = listState.layoutInfo.visibleItemsInfo.lastOrNull()?.index ?: 0
            total > 0 && last >= total - 4
        }
    }
    LaunchedEffect(nearEnd, uiState.workbenchNextOffset, uiState.workbenchLoading, uiState.workbenchHasMore) {
        if (nearEnd && uiState.workbenchHasMore && uiState.workbenchMoreError == null) viewModel.loadMoreWorkbench()
    }

    // Kept for the Workbench's lifetime so switching tabs doesn't reload the matrix.
    val matrixVm = androidx.lifecycle.viewmodel.compose.viewModel { com.example.intelfeed.ui.workbench.AttackMatrixViewModel(viewModel.repository) }
    val ransomwareVm = androidx.lifecycle.viewmodel.compose.viewModel { com.example.intelfeed.ui.workbench.RansomwareViewModel(viewModel.repository, viewModel.messenger) }

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = viewModel::closeWorkbenchSection) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = tr("Back to Workbench"), tint = TextPrimary)
                    }
                },
                title = {
                    Row(verticalAlignment = Alignment.Bottom) {
                        Text(tab.displayName(), fontSize = 20.sp, fontWeight = FontWeight.Bold, color = TextPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                        uiState.workbenchTotal?.takeIf { !tab.isView && tab != WorkbenchTab.THREATS }?.let {
                            Spacer(Modifier.width(8.dp))
                            Text(NumberFormat.getIntegerInstance().format(it), fontSize = 14.sp, color = TextMuted, modifier = Modifier.padding(bottom = 2.dp))
                        }
                    }
                },
                actions = {
                    if (tab == WorkbenchTab.CAMPAIGNS) {
                        IconButton(onClick = { showCreateCampaignDialog = true }) {
                            Icon(Icons.Default.Add, contentDescription = "New Campaign", tint = CyberBlue)
                        }
                    }
                    IconButton(onClick = {
                        when (tab) {
                            WorkbenchTab.ATTACK_MATRIX -> matrixVm.load()
                            WorkbenchTab.RANSOMWARE -> ransomwareVm.refresh()
                            else -> viewModel.loadWorkbench()
                        }
                    }) { Icon(Icons.Default.Refresh, contentDescription = "Refresh", tint = TextMuted) }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = SlateDark900)
            )
        },
        containerColor = SlateDark900
    ) { padding ->
        Column(modifier.fillMaxSize().padding(padding)) {
            WorkbenchQueryBar(tab, query, onSearch = viewModel::setWorkbenchSearch,
                onFilters = viewModel::setWorkbenchFilters, loadFields = viewModel.repository::loadWorkbenchFilters)

            if (tab == WorkbenchTab.ATTACK_MATRIX) {
                val matrixState by matrixVm.state.collectAsStateWithLifecycle()
                AttackMatrixView(matrixVm, matrixState, onOpenEntity = { viewModel.openEntity(it) })
            } else if (tab == WorkbenchTab.RANSOMWARE) {
                val ransomwareState by ransomwareVm.state.collectAsStateWithLifecycle()
                com.example.intelfeed.ui.workbench.RansomwareTracker(ransomwareVm, ransomwareState, onOpenEntity = { viewModel.openEntity(it) })
            } else PullToRefreshBox(
                isRefreshing = uiState.workbenchLoading && uiState.workbenchItems.isNotEmpty(),
                onRefresh = { viewModel.loadWorkbench() },
                modifier = Modifier.fillMaxSize()
            ) {
                when {
                    uiState.workbenchLoading && uiState.workbenchItems.isEmpty() -> LoadingBox(color = accent)
                    uiState.workbenchError != null && uiState.workbenchItems.isEmpty() -> ErrorState(
                        uiState.workbenchError, onRetry = { viewModel.loadWorkbench() }, modifier = Modifier.fillMaxSize()
                    )
                    uiState.workbenchItems.isEmpty() -> LazyColumn(Modifier.fillMaxSize()) {
                        item {
                            if (tab == WorkbenchTab.THREATS) {
                                // Says what the Open / Tracked / Handled view holds instead of blaming the filters.
                                val (title, message) = when (query.filters["state"]) {
                                    "tracked" -> "Nothing tracked" to "Track a threat to keep it here until you mark it handled."
                                    "handled" -> "Nothing handled or dismissed" to "Threats you mark handled or dismiss in this time window are listed here."
                                    else -> "No open threats" to "Nothing in this time window reaches the board. Try a longer window or fewer sources in the filters."
                                }
                                EmptyState(Icons.Default.Warning, tr(title), tr(message))
                            } else if (tab == WorkbenchTab.WATCHLIST && query.search.isBlank() && query.filters.isEmpty()) {
                                EmptyState(
                                    Icons.Default.Visibility,
                                    "You're not watching anything yet",
                                    "Open a threat actor, malware family, CVE, vendor or product and tap Watch. Its articles then get a boost in your Priority Queue."
                                )
                            } else {
                                Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                                    EmptyState(Icons.Default.Hub, tr("No results"),
                                        tr(if (query.filters.isNotEmpty() || query.search.isNotBlank()) "No items match your search and filters." else "There’s nothing in this section yet."))
                                    if (query.filters.isNotEmpty() || query.search.isNotBlank()) {
                                        TextButton(onClick = viewModel::clearWorkbenchQuery) { Text(tr("Clear search and filters")) }
                                    }
                                }
                            }
                        }
                    }
                    else -> {
                        // Entity directories are edge-to-edge rows; threats, reports, notes and review items are cards.
                        val flat = uiState.workbenchItems.firstOrNull() is WorkbenchRow.Entity
                        LazyColumn(
                            state = listState,
                            modifier = Modifier.fillMaxSize(),
                            contentPadding = if (flat) PaddingValues(bottom = 24.dp) else PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 24.dp),
                            verticalArrangement = Arrangement.spacedBy(if (flat) 0.dp else 10.dp)
                        ) {
                            items(uiState.workbenchItems, key = WorkbenchRow::key, contentType = { it.javaClass }) { row ->
                                when (row) {
                                    is WorkbenchRow.Review -> ReviewCard(row, viewModel::openEntity, { viewModel.openEntry(it) }, { evidenceId = it })
                                    is WorkbenchRow.Entity -> DirectoryRow(row.item, onClick = { viewModel.openEntity(row.item.ref) })
                                    is WorkbenchRow.Report -> ReportCard(row.item) { selectedReport = row.key }
                                    is WorkbenchRow.Note -> TelemetryNoteCard(row.item)
                                    is WorkbenchRow.UserNote -> UserNoteCard(row, onEntry = { id -> viewModel.openEntry(id) }, onEntity = { ref -> viewModel.openEntity(ref) })
                                    is WorkbenchRow.Threat -> ThreatCard(row.item, row.key in busyThreats,
                                        onState = { state ->
                                            busyThreats = busyThreats + row.key
                                            viewModel.updateThreatState(row.item, query.filters["window"] ?: "14d", state) {
                                                busyThreats = busyThreats - row.key
                                            }
                                        },
                                        onOpenEntity = viewModel::openEntity, onOpenThread = viewModel::openThread,
                                        onOpenEntry = { viewModel.openEntry(it) }, onHuntPack = { selectedHunt = row.key })
                                }
                            }
                            if (uiState.workbenchLoadingMore) item(key = "more") { InlineLoading(color = accent) }
                            else if (uiState.workbenchHasMore && uiState.workbenchMoreError != null) item(key = "retry") {
                                ErrorState(uiState.workbenchMoreError, onRetry = viewModel::loadMoreWorkbench)
                            }
                        }
                    }
                }
            }
        }
    }

    evidenceId?.let { id ->
        RelationshipEvidenceSheet(id, viewModel.repository, onDismiss = { evidenceId = null }) { entryId ->
            evidenceId = null
            viewModel.openEntry(entryId)
        }
    }
    selectedReport?.let { id ->
        val report = uiState.workbenchItems.filterIsInstance<WorkbenchRow.Report>().find { it.key == id }?.item
        if (report != null) ReportSheet(report, viewModel.repository, viewModel.viewModelScope, uiState.serverUrl, uiState.isAdmin) { selectedReport = null }
    }
    selectedHunt?.let { key ->
        val threat = uiState.workbenchItems.filterIsInstance<WorkbenchRow.Threat>().find { it.key == key }?.item
        if (threat != null) EntityType.fromKey(threat.entityType)?.let { type ->
            HuntPackSheet(EntityRef(type, threat.entityKey, threat.label), query.filters["window"] ?: "14d", viewModel.repository, viewModel.viewModelScope) { selectedHunt = null }
        }
    }
    if (showCreateCampaignDialog) {
        var name by remember { mutableStateOf("") }
        var description by remember { mutableStateOf("") }
        var creating by remember { mutableStateOf(false) }
        var createError by remember { mutableStateOf<String?>(null) }

        AlertDialog(
            onDismissRequest = { if (!creating) showCreateCampaignDialog = false },
            containerColor = SlateDark900,
            title = { Text("New Campaign", color = TextPrimary, fontWeight = FontWeight.Bold) },
            text = {
                Column {
                    Text("Create a tracked investigation campaign.", fontSize = 13.sp, color = TextSecondary)
                    Spacer(Modifier.height(12.dp))
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        placeholder = { Text("Campaign Name (e.g. Operation Sentinel)", fontSize = 13.sp, color = TextMuted) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = CyberBlue,
                            unfocusedBorderColor = SlateDark700,
                            focusedTextColor = TextPrimary,
                            unfocusedTextColor = TextPrimary
                        )
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = description,
                        onValueChange = { description = it },
                        placeholder = { Text("Objective / Scope (optional)", fontSize = 13.sp, color = TextMuted) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = CyberBlue,
                            unfocusedBorderColor = SlateDark700,
                            focusedTextColor = TextPrimary,
                            unfocusedTextColor = TextPrimary
                        )
                    )
                    if (createError != null) {
                        Spacer(Modifier.height(6.dp))
                        Text(createError!!, color = com.example.intelfeed.theme.CyberRed, fontSize = 12.sp)
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val n = name.trim()
                        if (n.isBlank()) return@Button
                        creating = true
                        createError = null
                        scope.launch {
                            viewModel.repository.createCampaign(n, description.takeIf { it.isNotBlank() }).fold(
                                onSuccess = {
                                    creating = false
                                    showCreateCampaignDialog = false
                                    viewModel.loadWorkbench()
                                },
                                onFailure = { err ->
                                    creating = false
                                    createError = err.localizedMessage ?: "Failed to create campaign"
                                }
                            )
                        }
                    },
                    enabled = name.isNotBlank() && !creating,
                    colors = ButtonDefaults.buttonColors(containerColor = CyberBlue)
                ) {
                    if (creating) {
                        CircularProgressIndicator(modifier = Modifier.size(16.dp), color = TextPrimary, strokeWidth = 2.dp)
                    } else {
                        Text("Create", color = TextPrimary, fontWeight = FontWeight.Bold)
                    }
                }
            },
            dismissButton = {
                Button(
                    onClick = { showCreateCampaignDialog = false },
                    enabled = !creating,
                    colors = ButtonDefaults.buttonColors(containerColor = SlateDark800)
                ) {
                    Text("Cancel", color = TextSecondary)
                }
            }
        )
    }
}

/** One entity in a directory: its initial in the type's color, the name, its tags and aliases on one line, and the article count. */
@Composable
private fun DirectoryRow(item: WorkbenchItem, onClick: () -> Unit) {
    val typeColor = item.ref.type.color()
    val watching = item.badges.any { it.label == WATCHING_BADGE }
    val tags = item.badges.filter { it.label != WATCHING_BADGE }.map { it.label }
    Column {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 12.dp)
        ) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier.size(40.dp).clip(CircleShape).background(typeColor.copy(alpha = 0.18f))
            ) {
                Text(item.title.trim().take(1).uppercase(), fontSize = 15.sp, fontWeight = FontWeight.Bold, color = typeColor)
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        item.title,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = if (item.monospaceTitle) typeColor else TextPrimary,
                        fontFamily = if (item.monospaceTitle) FontFamily.Monospace else FontFamily.Default,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    if (watching) {
                        Spacer(Modifier.width(6.dp))
                        Icon(Icons.Default.Visibility, contentDescription = tr("Watching"), tint = CyberGreen, modifier = Modifier.size(14.dp))
                    }
                }
                val secondary = (tags + listOfNotNull(item.subtitle)).joinToString(" · ")
                if (secondary.isNotBlank()) {
                    Text(secondary, fontSize = 13.sp, color = TextMuted, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(top = 3.dp))
                }
            }
            item.articleCount?.takeIf { it > 0 }?.let { count ->
                Spacer(Modifier.width(12.dp))
                Column(horizontalAlignment = Alignment.End) {
                    Text(NumberFormat.getIntegerInstance().format(count), fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = TextSecondary)
                    Text(tr(if (count == 1) "article" else "articles"), fontSize = 11.sp, color = TextMuted)
                }
            }
        }
        HorizontalDivider(color = SlateDark700)
    }
}

