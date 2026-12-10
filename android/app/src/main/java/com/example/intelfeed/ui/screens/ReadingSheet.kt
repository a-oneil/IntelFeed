package com.example.intelfeed.ui.screens

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Article
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.Bookmark
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DateRange
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Schedule
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.intelfeed.data.model.Category
import com.example.intelfeed.data.model.DiscoveredFeed
import com.example.intelfeed.data.model.FeedSource
import com.example.intelfeed.data.model.SavedSearch
import com.example.intelfeed.data.repository.FeedFilter
import com.example.intelfeed.theme.CyberAmber
import com.example.intelfeed.theme.CyberBlue
import com.example.intelfeed.theme.CyberGreen
import com.example.intelfeed.theme.CyberRed
import com.example.intelfeed.theme.SlateDark600
import com.example.intelfeed.theme.SlateDark800
import com.example.intelfeed.theme.SlateDark900
import com.example.intelfeed.theme.TextMuted
import com.example.intelfeed.theme.TextPrimary
import com.example.intelfeed.theme.TextSecondary
import com.example.intelfeed.ui.IntelFeedUiState
import com.example.intelfeed.ui.components.AddFeedDialog
import com.example.intelfeed.ui.i18n.LocalStrings
import com.example.intelfeed.ui.i18n.localizedLabel

private const val UNCATEGORIZED = "__uncategorized__"
private const val MUTED = "__muted__"

/** The views shown as tiles at the top of the sheet; the rest are chips under them. */
private val TILE_VIEWS = listOf(FeedFilter.PRIORITY_QUEUE, FeedFilter.UNREAD, FeedFilter.LAST_24H, FeedFilter.WATCHED)
private val CHIP_VIEWS = listOf(FeedFilter.THIS_WEEK, FeedFilter.ALL, FeedFilter.STARRED, FeedFilter.BOOKMARKED)

/** One row of the flattened folder tree. */
private sealed interface TreeRow {
    val key: String

    data class Folder(val category: Category, val depth: Int, val unread: Int, val expanded: Boolean, val hasContent: Boolean) : TreeRow {
        override val key get() = "c:${category.id}"
    }

    data class Feed(val feed: FeedSource, val depth: Int) : TreeRow {
        override val key get() = "f:${feed.id}"
    }
}

/**
 * The Reading sheet, opened from the feed's title. It is the desktop sidebar's Reading mode: the quick views,
 * the folder and feed tree with unread counts, saved searches, Add feed and settings.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun ReadingSheet(
    uiState: IntelFeedUiState,
    onDismiss: () -> Unit,
    onFilterSelect: (FeedFilter) -> Unit,
    onCategorySelect: (String, String) -> Unit,
    onFeedSelect: (String, String) -> Unit,
    onOpenSettings: () -> Unit,
    onRetry: () -> Unit,
    onOpenSavedSearch: (SavedSearch) -> Unit,
    onDeleteSavedSearch: (SavedSearch) -> Unit,
    onDiscoverFeeds: (url: String, onResult: (Result<List<DiscoveredFeed>>) -> Unit) -> Unit,
    onSubscribe: (feed: DiscoveredFeed, categoryId: String?, intervalMinutes: Int?) -> Unit,
    onAddArticle: (url: String) -> Unit
) {
    val strings = LocalStrings.current
    var expanded by rememberSaveable { mutableStateOf(setOf<String>()) }
    var query by rememberSaveable { mutableStateOf("") }
    var showAddFeed by rememberSaveable { mutableStateOf(false) }
    var searchToDelete by remember { mutableStateOf<SavedSearch?>(null) }
    val scoped = uiState.selectedCategoryId != null || uiState.selectedFeedId != null

    val rows = remember(uiState.categories, uiState.feeds, expanded, query) { treeRows(uiState.categories, uiState.feeds, expanded, query) }

    searchToDelete?.let { saved ->
        AlertDialog(
            onDismissRequest = { searchToDelete = null },
            title = { Text("Delete saved search?") },
            text = { Text("“${saved.label}” will be removed. Your articles won’t be affected.") },
            confirmButton = {
                TextButton(onClick = { onDeleteSavedSearch(saved); searchToDelete = null }) { Text("Delete", color = CyberRed) }
            },
            dismissButton = { TextButton(onClick = { searchToDelete = null }) { Text("Cancel") } }
        )
    }
    if (showAddFeed) {
        AddFeedDialog(
            categories = uiState.categories,
            onDismiss = { showAddFeed = false },
            onDiscover = onDiscoverFeeds,
            onSubscribe = onSubscribe,
            onAddArticle = onAddArticle
        )
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = SlateDark800,
        shape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp)
    ) {
        LazyColumn(
            modifier = Modifier.fillMaxWidth().imePadding(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 24.dp)
        ) {
            item(key = "header") {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Text(strings.navReading, fontSize = 18.sp, fontWeight = FontWeight.Bold, color = TextPrimary, modifier = Modifier.weight(1f))
                    IconButton(onClick = onOpenSettings) {
                        Icon(Icons.Default.Settings, contentDescription = strings.readingSettings, tint = TextMuted)
                    }
                }
                JumpField(query, onChange = { query = it }, placeholder = strings.readingJumpTo)
            }

            if (query.isBlank()) {
                item(key = "views") {
                    SheetLabel(strings.readingViews)
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        TILE_VIEWS.chunked(2).forEach { pair ->
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                pair.forEach { filter ->
                                    ViewTile(
                                        filter = filter,
                                        label = filter.localizedLabel(strings),
                                        count = uiState.viewCounts.forFilter(filter),
                                        selected = uiState.selectedFilter == filter && !scoped,
                                        onClick = { onFilterSelect(filter) },
                                        modifier = Modifier.weight(1f)
                                    )
                                }
                            }
                        }
                    }
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.padding(top = 8.dp)
                    ) {
                        CHIP_VIEWS.forEach { filter ->
                            SheetChip(
                                label = filter.localizedLabel(strings),
                                count = uiState.viewCounts.forFilter(filter),
                                selected = uiState.selectedFilter == filter && !scoped,
                                onClick = { onFilterSelect(filter) }
                            )
                        }
                    }
                }
            }

            item(key = "folders-header") {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) {
                    Text(strings.readingFolders, fontSize = 12.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.8.sp, color = TextMuted, modifier = Modifier.weight(1f))
                    TextButton(onClick = { showAddFeed = true }, contentPadding = PaddingValues(horizontal = 4.dp)) {
                        Icon(Icons.Default.Add, contentDescription = null, tint = CyberBlue, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(strings.readingAddFeed, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = CyberBlue)
                    }
                }
                if (uiState.feedTreeError != null) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(uiState.feedTreeError, color = CyberAmber, fontSize = 12.sp, modifier = Modifier.weight(1f))
                        TextButton(onClick = onRetry) { Text("Retry") }
                    }
                }
                if (query.isNotBlank() && rows.isEmpty()) {
                    Text("Nothing matches \"$query\"", color = TextMuted, fontSize = 13.sp, modifier = Modifier.padding(vertical = 12.dp))
                }
            }
            items(rows, key = { it.key }) { row ->
                when (row) {
                    is TreeRow.Folder -> FolderRow(
                        row = row,
                        selected = uiState.selectedCategoryId == row.category.id,
                        onSelect = {
                            if (row.category.id == UNCATEGORIZED || row.category.id == MUTED) expanded = expanded.toggle(row.category.id)
                            else onCategorySelect(row.category.id, row.category.name)
                        },
                        onToggle = { expanded = expanded.toggle(row.category.id) }
                    )
                    is TreeRow.Feed -> FeedRow(
                        feed = row.feed,
                        depth = row.depth,
                        selected = uiState.selectedFeedId == row.feed.id,
                        onClick = { onFeedSelect(row.feed.id, row.feed.displayTitle) }
                    )
                }
            }

            if (query.isBlank() && uiState.savedSearches.isNotEmpty()) {
                item(key = "saved") {
                    SheetLabel("SAVED SEARCHES")
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        uiState.savedSearches.forEach { saved ->
                            SheetChip(
                                label = saved.label,
                                count = saved.unreadCount,
                                selected = false,
                                onClick = { onOpenSavedSearch(saved) },
                                onLongClick = { searchToDelete = saved }
                            )
                        }
                    }
                }
            }
        }
    }
}

/** The folder tree flattened to rows. A non-blank [query] lists the matching folders and feeds instead. */
private fun treeRows(categories: List<Category>, feeds: List<FeedSource>, expanded: Set<String>, query: String): List<TreeRow> {
    val active = feeds.filter { !it.isMuted }
    val muted = feeds.filter { it.isMuted }
    val byCategory = active.groupBy { it.categoryId ?: UNCATEGORIZED }
    val known = buildSet {
        fun collect(c: Category) { add(c.id); c.children.forEach(::collect) }
        categories.forEach(::collect)
    }
    fun unreadIn(c: Category): Int = (byCategory[c.id]?.sumOf { it.unreadCount } ?: 0) + c.children.sumOf { unreadIn(it) }

    val q = query.trim()
    if (q.isNotEmpty()) {
        val folders = buildList {
            fun collect(c: Category) { add(c); c.children.forEach(::collect) }
            categories.forEach(::collect)
        }.filter { it.name.contains(q, ignoreCase = true) }
            .map { TreeRow.Folder(it, 0, unreadIn(it), expanded = false, hasContent = false) }
        val matches = feeds.filter { it.displayTitle.contains(q, ignoreCase = true) }
            .sortedBy { it.displayTitle.lowercase() }
            .map { TreeRow.Feed(it, 0) }
        return folders + matches
    }
    return buildList {
        fun add(c: Category, depth: Int) {
            val open = c.id in expanded
            val own = byCategory[c.id].orEmpty()
            add(TreeRow.Folder(c, depth, unreadIn(c), open, own.isNotEmpty() || c.children.isNotEmpty()))
            if (open) {
                c.children.sortedBy { it.position }.forEach { add(it, depth + 1) }
                own.sortedBy { it.displayTitle.lowercase() }.forEach { add(TreeRow.Feed(it, depth + 1)) }
            }
        }
        categories.sortedBy { it.position }.forEach { add(it, 0) }
        val loose = active.filter { it.categoryId == null || it.categoryId !in known }
        if (loose.isNotEmpty()) {
            val open = UNCATEGORIZED in expanded
            add(TreeRow.Folder(Category(UNCATEGORIZED, "Uncategorized"), 0, loose.sumOf { it.unreadCount }, open, true))
            if (open) loose.sortedBy { it.displayTitle.lowercase() }.forEach { add(TreeRow.Feed(it, 1)) }
        }
        if (muted.isNotEmpty()) {
            val open = MUTED in expanded
            add(TreeRow.Folder(Category(MUTED, "Muted feeds"), 0, muted.sumOf { it.unreadCount }, open, true))
            if (open) muted.sortedBy { it.displayTitle.lowercase() }.forEach { add(TreeRow.Feed(it, 1)) }
        }
    }
}

private fun Set<String>.toggle(id: String) = if (id in this) this - id else this + id

@Composable
private fun JumpField(value: String, onChange: (String) -> Unit, placeholder: String) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 4.dp, bottom = 4.dp)
            .heightIn(min = 46.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(SlateDark900)
            .border(1.dp, SlateDark600, RoundedCornerShape(12.dp))
            .padding(horizontal = 12.dp)
    ) {
        Icon(Icons.Default.Search, contentDescription = null, tint = TextMuted, modifier = Modifier.size(18.dp))
        Spacer(Modifier.width(10.dp))
        Box(Modifier.weight(1f)) {
            if (value.isEmpty()) Text(placeholder, color = TextMuted, fontSize = 15.sp, maxLines = 1)
            BasicTextField(
                value = value,
                onValueChange = onChange,
                singleLine = true,
                textStyle = TextStyle(color = TextPrimary, fontSize = 15.sp),
                cursorBrush = SolidColor(CyberBlue),
                modifier = Modifier.fillMaxWidth()
            )
        }
        if (value.isNotEmpty()) {
            IconButton(onClick = { onChange("") }, modifier = Modifier.size(36.dp)) {
                Icon(Icons.Default.Close, contentDescription = "Clear", tint = TextMuted, modifier = Modifier.size(18.dp))
            }
        }
    }
}

@Composable
private fun SheetLabel(text: String) {
    Text(
        text,
        fontSize = 12.sp,
        fontWeight = FontWeight.Bold,
        letterSpacing = 0.8.sp,
        color = TextMuted,
        modifier = Modifier.padding(top = 16.dp, bottom = 8.dp)
    )
}

/** A view's icon and color. Unread has no icon: its tile shows the unread dot instead. */
private fun viewIcon(filter: FeedFilter): Pair<ImageVector?, Color> = when (filter) {
    FeedFilter.PRIORITY_QUEUE -> Icons.Default.Bolt to CyberAmber
    FeedFilter.UNREAD -> null to CyberBlue
    FeedFilter.LAST_24H -> Icons.Default.Schedule to TextMuted
    FeedFilter.THIS_WEEK -> Icons.Default.DateRange to TextMuted
    FeedFilter.WATCHED -> Icons.Default.Visibility to CyberGreen
    FeedFilter.ALL -> Icons.AutoMirrored.Filled.Article to TextMuted
    FeedFilter.STARRED -> Icons.Default.Star to CyberAmber
    FeedFilter.BOOKMARKED -> Icons.Default.Bookmark to CyberBlue
}

@Composable
private fun ViewTile(filter: FeedFilter, label: String, count: Int?, selected: Boolean, onClick: () -> Unit, modifier: Modifier = Modifier) {
    val (icon, tint) = viewIcon(filter)
    val shape = RoundedCornerShape(14.dp)
    Column(
        verticalArrangement = Arrangement.spacedBy(6.dp),
        modifier = modifier
            .heightIn(min = 72.dp)
            .clip(shape)
            .background(if (selected) tint.copy(alpha = 0.10f) else SlateDark900)
            .border(1.dp, if (selected) tint else SlateDark600, shape)
            .clickable(onClick = onClick)
            .padding(12.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (icon == null) {
                Box(Modifier.size(18.dp), contentAlignment = Alignment.Center) { Box(Modifier.size(9.dp).background(tint, CircleShape)) }
            } else {
                Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(18.dp))
            }
            Spacer(Modifier.width(8.dp))
            Text(label, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = TextPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Text(
            when {
                count == null -> " "
                filter == FeedFilter.PRIORITY_QUEUE -> "${countLabel(count)} unread"
                else -> countLabel(count)
            },
            fontSize = 12.sp,
            color = TextMuted,
            fontWeight = FontWeight.Medium
        )
    }
}

private fun countLabel(count: Int) = if (count > 999) "999+" else "$count"

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun SheetChip(label: String, count: Int?, selected: Boolean, onClick: () -> Unit, onLongClick: (() -> Unit)? = null) {
    val shape = RoundedCornerShape(18.dp)
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .heightIn(min = 36.dp)
            .clip(shape)
            .background(if (selected) CyberBlue.copy(alpha = 0.14f) else SlateDark900)
            .border(1.dp, if (selected) CyberBlue else SlateDark600, shape)
            .combinedClickable(onClick = onClick, onLongClick = onLongClick, onLongClickLabel = onLongClick?.let { "Delete" })
            .padding(horizontal = 14.dp)
    ) {
        Text(label, fontSize = 13.sp, color = if (selected) CyberBlue else TextSecondary, maxLines = 1, overflow = TextOverflow.Ellipsis)
        if (count != null && count > 0) {
            Spacer(Modifier.width(6.dp))
            Text(countLabel(count), fontSize = 12.sp, color = TextMuted, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
private fun FolderRow(row: TreeRow.Folder, selected: Boolean, onSelect: () -> Unit, onToggle: () -> Unit) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .clip(RoundedCornerShape(10.dp))
            .background(if (selected) CyberBlue.copy(alpha = 0.12f) else Color.Transparent)
            .clickable(onClick = onSelect)
            .padding(start = (row.depth * 20).dp, end = 4.dp)
    ) {
        if (row.hasContent) {
            IconButton(onClick = onToggle, modifier = Modifier.size(36.dp)) {
                Icon(
                    if (row.expanded) Icons.Default.ExpandMore else Icons.Default.KeyboardArrowRight,
                    contentDescription = if (row.expanded) "Collapse ${row.category.name}" else "Show feeds in ${row.category.name}",
                    tint = TextMuted,
                    modifier = Modifier.size(20.dp)
                )
            }
        } else {
            Spacer(Modifier.width(36.dp))
        }
        Text(
            row.category.name,
            fontSize = 15.sp,
            fontWeight = if (row.expanded || selected) FontWeight.SemiBold else FontWeight.Normal,
            color = if (selected) CyberBlue else TextPrimary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        if (row.unread > 0) Text(countLabel(row.unread), fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = TextMuted, modifier = Modifier.padding(end = 8.dp))
    }
}

@Composable
private fun FeedRow(feed: FeedSource, depth: Int, selected: Boolean, onClick: () -> Unit) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .clip(RoundedCornerShape(10.dp))
            .background(if (selected) CyberBlue.copy(alpha = 0.12f) else Color.Transparent)
            .clickable(onClick = onClick)
            .padding(start = (36 + depth * 20 - if (depth > 0) 20 else 0).dp, end = 12.dp)
    ) {
        Text(
            feed.displayTitle,
            fontSize = 14.sp,
            color = when {
                selected -> CyberBlue
                feed.isMuted -> TextMuted
                else -> TextSecondary
            },
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        if (feed.errorCount > 0) {
            Icon(Icons.Default.Warning, contentDescription = "Fetch errors", tint = CyberAmber, modifier = Modifier.padding(horizontal = 6.dp).size(13.dp))
        }
        if (feed.unreadCount > 0) Text(countLabel(feed.unreadCount), fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = TextMuted)
    }
}
