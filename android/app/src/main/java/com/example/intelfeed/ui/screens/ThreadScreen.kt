package com.example.intelfeed.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.fillMaxHeight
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.AutoStories
import androidx.compose.material.icons.filled.DoneAll
import androidx.compose.material.icons.filled.Bookmark
import androidx.compose.material.icons.filled.BookmarkBorder
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.StarBorder
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import com.example.intelfeed.theme.CyberAmber
import com.example.intelfeed.theme.CyberGreen
import com.example.intelfeed.ui.thread.CoverageRow
import com.example.intelfeed.ui.thread.CoverageSort
import com.example.intelfeed.ui.thread.coverageRows
import com.example.intelfeed.ui.thread.newForYou
import com.example.intelfeed.util.ShareSheet
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.intelfeed.LocalSnackbarHostState
import com.example.intelfeed.data.model.EntityType
import com.example.intelfeed.data.model.ThreadBeat
import com.example.intelfeed.data.model.ThreadDetail
import com.example.intelfeed.data.model.ThreadMember
import com.example.intelfeed.theme.CyberBlue
import com.example.intelfeed.theme.ThemeEngine
import com.example.intelfeed.theme.SlateDark700
import com.example.intelfeed.theme.SlateDark900
import com.example.intelfeed.theme.TextMuted
import com.example.intelfeed.theme.TextPrimary
import com.example.intelfeed.theme.TextSecondary
import com.example.intelfeed.ui.components.CardSurface
import com.example.intelfeed.ui.components.ErrorState
import com.example.intelfeed.ui.components.LoadingBox
import com.example.intelfeed.ui.components.Pill
import com.example.intelfeed.ui.components.ScoreBadge
import com.example.intelfeed.ui.components.SectionHeader
import com.example.intelfeed.ui.components.color
import com.example.intelfeed.ui.thread.ThreadUiState
import com.example.intelfeed.ui.thread.ThreadViewModel
import com.example.intelfeed.data.model.EntryNote
import com.example.intelfeed.data.model.canEdit
import com.example.intelfeed.theme.CyberRed
import com.example.intelfeed.ui.components.tagColor
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Tag
import androidx.compose.material3.AlertDialog
import com.example.intelfeed.util.DateUtils
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ThreadScreen(
    viewModel: ThreadViewModel,
    fallbackTitle: String?,
    onBack: () -> Unit,
    onOpenEntry: (String, List<String>) -> Unit,
    onOpenEntity: (EntityType, String, String) -> Unit,
    onOpenThread: (String, String?) -> Unit,
    onSearchTag: (String) -> Unit = {}
) {
    var showTagPicker by remember { mutableStateOf(false) }
    var editingNote by remember { mutableStateOf<NoteDraft?>(null) }
    var noteToDelete by remember { mutableStateOf<EntryNote?>(null) }
    val state by viewModel.state.collectAsStateWithLifecycle()
    val detail = state.detail

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = TextPrimary) } },
                title = {
                    Column {
                        Text("STORY", fontSize = 11.sp, color = ThemeEngine.domainAccentColor("intel"), fontWeight = FontWeight.Bold)
                        Text(detail?.title ?: fallbackTitle ?: "Story", fontSize = 16.sp, fontWeight = FontWeight.Bold, color = TextPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                },
                actions = {
                    // The web story page's top bar: Bookmark, Star, Read, then More (Share). Star and bookmark need a server that has them.
                    detail?.isBookmarked?.let { on ->
                        IconButton(onClick = viewModel::toggleBookmark) {
                            Icon(if (on) Icons.Default.Bookmark else Icons.Default.BookmarkBorder, contentDescription = if (on) "Remove the story's bookmark" else "Bookmark the story", tint = if (on) CyberBlue else TextSecondary)
                        }
                    }
                    detail?.isStarred?.let { on ->
                        IconButton(onClick = viewModel::toggleStar) {
                            Icon(if (on) Icons.Default.Star else Icons.Default.StarBorder, contentDescription = if (on) "Unstar the story" else "Star the story", tint = if (on) CyberAmber else TextSecondary)
                        }
                    }
                    if (detail != null && detail.members.any { !it.isRead }) {
                        IconButton(onClick = viewModel::markAllRead) { Icon(Icons.Default.DoneAll, contentDescription = "Mark the whole story read", tint = TextSecondary) }
                    }
                    if (detail?.id != null) {
                        val context = LocalContext.current
                        var menuOpen by remember { mutableStateOf(false) }
                        Box {
                            IconButton(onClick = { menuOpen = true }) { Icon(Icons.Default.MoreVert, contentDescription = "More", tint = TextSecondary) }
                            DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                                DropdownMenuItem(
                                    text = { Text("Share story") },
                                    leadingIcon = { Icon(Icons.Default.Share, null) },
                                    onClick = {
                                        menuOpen = false
                                        val title = detail.title ?: "Story"
                                        viewModel.createShareLink { link -> ShareSheet.shareText(context, "$title\n$link", title) }
                                    }
                                )
                            }
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = SlateDark900)
            )
        },
        snackbarHost = { SnackbarHost(LocalSnackbarHostState.current) },
        containerColor = SlateDark900
    ) { padding ->
        when {
            detail == null && state.loading -> LoadingBox(Modifier.padding(padding), color = ThemeEngine.domainAccentColor("intel"))
            detail == null -> ErrorState(state.error ?: "This story couldn't be loaded.", onRetry = viewModel::load, modifier = Modifier.padding(padding).fillMaxSize())
            else -> ThreadBody(
                detail, Modifier.padding(padding), onOpenEntry, onOpenEntity, onOpenThread,
                onMarkAllRead = viewModel::markAllRead,
                coverageSort = state.coverageSort,
                onCoverageSort = viewModel::setCoverageSort,
                state = state,
                onTagClick = onSearchTag,
                onEditTags = { viewModel.loadAllTags(); showTagPicker = true },
                onEditNote = { note -> editingNote = note?.let { NoteDraft(it, it.title.orEmpty(), it.displayText, it.isPinned) } ?: NoteDraft(null, "", "", false) },
                onDeleteNote = { noteToDelete = it },
                onRetryNotes = viewModel::retryNotes
            )
        }
    }

    if (showTagPicker) {
        TagPickerSheet(
            tags = state.tags,
            allTags = state.allTags,
            allTagsLoading = state.allTagsLoading,
            onDismiss = { showTagPicker = false },
            onAdd = viewModel::addTag,
            onRemove = viewModel::removeTag,
            onCreate = viewModel::createAndAddTag,
            onDelete = viewModel::deleteTag
        )
    }
    editingNote?.let { draft ->
        NoteEditorSheet(
            draft = draft,
            onDismiss = { editingNote = null },
            onSave = { title, body, pinned, done ->
                viewModel.saveNote(draft.existing, title, body, pinned) { saved -> done(saved); if (saved) editingNote = null }
            }
        )
    }
    noteToDelete?.let { note ->
        AlertDialog(
            onDismissRequest = { noteToDelete = null },
            title = { Text("Delete this note?") },
            text = { Text("It's removed for everyone on the server.") },
            confirmButton = { TextButton(onClick = { viewModel.deleteNote(note); noteToDelete = null }) { Text("Delete", color = CyberRed) } },
            dismissButton = { TextButton(onClick = { noteToDelete = null }) { Text("Cancel") } }
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ThreadBody(
    detail: ThreadDetail,
    modifier: Modifier,
    onOpenEntry: (String, List<String>) -> Unit,
    onOpenEntity: (EntityType, String, String) -> Unit,
    onOpenThread: (String, String?) -> Unit,
    onMarkAllRead: () -> Unit,
    coverageSort: CoverageSort,
    onCoverageSort: (CoverageSort) -> Unit,
    state: ThreadUiState,
    onTagClick: (String) -> Unit,
    onEditTags: () -> Unit,
    // Null = a new note on the story.
    onEditNote: (EntryNote?) -> Unit,
    onDeleteNote: (EntryNote) -> Unit,
    onRetryNotes: () -> Unit
) {
    val coverage = remember(detail.members, coverageSort) { coverageRows(detail.members, coverageSort) }
    val fresh = remember(detail.members) { newForYou(detail.members) }
    // Paging in the reader follows the coverage list's order.
    val memberIds = coverage.filterIsInstance<CoverageRow.Article>().map { it.member.entryId }
    val titles = detail.members.associate { it.entryId to it.title }
    val unread = detail.members.count { !it.isRead }

    val sortedBeats = remember(detail.beats) { detail.beats.sortedBy { it.position } }

    LazyColumn(modifier = modifier.fillMaxSize(), contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp)) {
        item(key = "header") {
            Column {
                // The web story header: status and date range, who reported it first, title, summary, then the stats.
                val origin = detail.members.firstOrNull { it.role == "origin" } ?: detail.members.minByOrNull { it.publishedAt ?: "\uFFFF" }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    detail.status?.let { status ->
                        Text(
                            status.uppercase(Locale.US),
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold,
                            letterSpacing = 0.8.sp,
                            color = if (status == "active" || status == "open") CyberBlue else TextMuted
                        )
                        Spacer(Modifier.width(10.dp))
                    }
                    val range = listOfNotNull(detail.firstSeen, detail.lastSeen).map { DateUtils.dayLabel(it) }.distinct()
                    if (range.isNotEmpty()) Text(range.joinToString(" to "), fontSize = 12.sp, color = TextMuted)
                }
                origin?.let { o ->
                    (o.source ?: o.feedTitle)?.let { Text("first reported by $it", fontSize = 12.sp, color = TextMuted, modifier = Modifier.padding(top = 2.dp)) }
                }
                Spacer(Modifier.height(8.dp))
                Text(detail.title ?: "Story", fontSize = 24.sp, fontWeight = FontWeight.Bold, color = TextPrimary, lineHeight = 30.sp)
                detail.summary?.takeIf { it.isNotBlank() }?.let {
                    Spacer(Modifier.height(10.dp))
                    Text(it, fontSize = 15.sp, color = TextSecondary, lineHeight = 22.sp)
                }
                Spacer(Modifier.height(10.dp))
                val y = detail.threadYield
                Text(
                    listOfNotNull(
                        "${detail.members.size.coerceAtLeast(detail.entryCount)} articles",
                        "${detail.sourceCount} outlets",
                        if (unread > 0) "$unread unread" else "all read",
                        y?.techniques?.takeIf { it > 0 }?.let { "$it techniques" },
                        y?.cves?.takeIf { it > 0 }?.let { "$it CVEs" },
                        y?.rules?.takeIf { it > 0 }?.let { "$it rules" },
                        y?.echoesFolded?.takeIf { it > 0 }?.let { "$it re-reports grouped" }
                    ).joinToString(" · "),
                    fontSize = 13.sp,
                    color = TextMuted
                )
                if (detail.keyEntities.isNotEmpty()) {
                    Spacer(Modifier.height(12.dp))
                    // Entity chips with how many of the story's articles mention each, as on the web.
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        detail.keyEntities.take(16).forEach { ke ->
                            val type = EntityType.fromKey(ke.entityType)
                            val id = ke.entityId
                            val label = if (ke.count > 0) "${ke.label}  ${ke.count}" else ke.label
                            if (type != null && id != null) Pill(label, type.color(), onClick = { onOpenEntity(type, id, ke.label) })
                            else Pill(label, TextSecondary)
                        }
                    }
                }
                if (detail.id != null) {
                    Spacer(Modifier.height(12.dp))
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        state.tags.forEach { tag -> Pill("#${tag.name}", tagColor(tag.color), onClick = { onTagClick(tag.name) }) }
                        Pill(if (state.tags.isEmpty()) "Add tag" else "Edit tags", TextSecondary, leadingIcon = Icons.Default.Tag, onClick = onEditTags)
                    }
                }
            }
        }

        if (fresh.isNotEmpty() && fresh.size < detail.members.size) {
            item(key = "fresh-header", contentType = "header") { SectionHeader("New for you") }
            items(fresh, key = { "f:" + it.entryId }, contentType = { "member" }) { member ->
                MemberRow(member, nested = false, onClick = { onOpenEntry(member.entryId, memberIds) })
            }
        }

        if (detail.beats.isNotEmpty()) {
            item(key = "beats-header", contentType = "header") { SectionHeader("Timeline") }
            items(sortedBeats, key = { "beat:" + (it.id ?: it.position.toString()) }, contentType = { "beat" }) { beat ->
                BeatRow(beat, titles, onOpen = { id -> onOpenEntry(id, memberIds) })
            }
        }

        item(key = "coverage-header", contentType = "header") {
            Column {
                SectionHeader("Coverage · ${detail.members.size} articles", trailing = {
                    if (unread > 0) TextButton(onClick = onMarkAllRead) { Text("Mark all read") }
                })
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth().padding(bottom = 6.dp)) {
                    CoverageSort.entries.forEachIndexed { index, sort ->
                        SegmentedButton(
                            selected = coverageSort == sort,
                            onClick = { onCoverageSort(sort) },
                            shape = SegmentedButtonDefaults.itemShape(index, CoverageSort.entries.size),
                            colors = SegmentedButtonDefaults.colors(
                                activeContainerColor = CyberBlue.copy(alpha = 0.16f),
                                activeContentColor = TextPrimary,
                                activeBorderColor = SlateDark700,
                                inactiveContainerColor = SlateDark900,
                                inactiveContentColor = TextSecondary,
                                inactiveBorderColor = SlateDark700
                            ),
                            icon = {},
                            label = { Text(sort.label, fontSize = 13.sp) }
                        )
                    }
                }
            }
        }
        items(coverage, key = { it.key }, contentType = { if (it is CoverageRow.Outlet) "outlet" else "member" }) { row ->
            when (row) {
                is CoverageRow.Outlet -> Text(
                    "${row.name} · ${row.count}",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TextMuted,
                    modifier = Modifier.padding(top = 10.dp, bottom = 2.dp)
                )
                is CoverageRow.Article -> MemberRow(row.member, nested = row.nested, onClick = { onOpenEntry(row.member.entryId, memberIds) })
            }
        }

        if (detail.id != null) {
            item(key = "notes-header", contentType = "header") {
                val count = state.notes.size + state.articleNotes.size
                SectionHeader("Notes" + if (count > 0) " ($count)" else "", trailing = {
                    TextButton(onClick = { onEditNote(null) }) {
                        Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Add note")
                    }
                })
            }
            when {
                state.notesError != null -> item(key = "notes-error") {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(state.notesError, color = CyberAmber, fontSize = 13.sp, modifier = Modifier.weight(1f))
                        TextButton(onClick = onRetryNotes) { Text("Retry") }
                    }
                }
                state.notes.isEmpty() && state.articleNotes.isEmpty() -> item(key = "notes-empty") {
                    Text(if (state.notesLoading) "Loading notes…" else "No notes yet. Notes are visible to everyone on your IntelFeed server.", color = TextMuted, fontSize = 13.sp)
                }
            }
            items(state.notes, key = { "note:" + it.id }, contentType = { "note" }) { note ->
                StoryNote(note, state.currentUser.canEdit(note), onEdit = { onEditNote(note) }, onDelete = { onDeleteNote(note) })
            }
            // Notes on the story's articles, each under a link to its article, as the web lists them.
            items(state.articleNotes, key = { "anote:" + it.id }, contentType = { "article-note" }) { note ->
                Column {
                    note.entryId?.let { entryId ->
                        TextButton(onClick = { onOpenEntry(entryId, memberIds) }, contentPadding = PaddingValues(0.dp)) {
                            Text("On: " + (note.entryTitle ?: titles[entryId] ?: "an article"), fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                    StoryNote(note, state.currentUser.canEdit(note), onEdit = { onEditNote(note) }, onDelete = { onDeleteNote(note) })
                }
            }
        }

        if (detail.nearest.isNotEmpty()) {
            item(key = "nearest-header", contentType = "header") { SectionHeader("Related stories") }
            items(detail.nearest, key = { "n:" + it.slug }, contentType = { "nearest" }) { near ->
                CardSurface(modifier = Modifier.padding(vertical = 4.dp).clip(RoundedCornerShape(12.dp)).clickable { onOpenThread(near.slug, near.title) }) {
                    Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.AutoStories, contentDescription = null, tint = ThemeEngine.domainAccentColor("intel"), modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(10.dp))
                        Column(Modifier.weight(1f)) {
                            Text(near.title ?: near.slug, fontSize = 14.sp, color = TextPrimary, maxLines = 2, overflow = TextOverflow.Ellipsis)
                            Text(
                                listOfNotNull("${near.entryCount} articles", near.status, near.similarity?.let { "${(it * 100).toInt()}% similar" }).joinToString(" · "),
                                fontSize = 12.sp, color = TextMuted
                            )
                        }
                    }
                }
            }
        }
        item(key = "end", contentType = "spacer") { Spacer(Modifier.height(24.dp)) }
    }
}

@Composable
private fun StoryNote(note: EntryNote, canEdit: Boolean, onEdit: () -> Unit, onDelete: () -> Unit) {
    NoteCard(
        title = note.title,
        body = note.displayText,
        author = note.creatorUsername,
        time = note.updatedAt ?: note.createdAt,
        pinned = note.isPinned,
        canEdit = canEdit,
        onEdit = onEdit,
        onDelete = onDelete,
        modifier = Modifier.padding(vertical = 4.dp)
    )
}

@Composable
private fun BeatRow(beat: ThreadBeat, titles: Map<String, String>, onOpen: (String) -> Unit) {
    Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min).padding(vertical = 4.dp)) {
        // Timeline rail, as tall as the beat's text.
        Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.width(18.dp).fillMaxHeight()) {
            Box(Modifier.padding(top = 5.dp).size(10.dp).background(ThemeEngine.domainAccentColor("intel"), CircleShape))
            Box(Modifier.width(2.dp).weight(1f).background(SlateDark700))
        }
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Text(
                listOfNotNull(
                    beat.occurredAt?.let { DateUtils.dayLabel(it) },
                    beat.kind?.replace('_', ' ')?.replaceFirstChar { it.titlecase(Locale.US) }
                ).joinToString(" · "),
                fontSize = 12.sp,
                color = ThemeEngine.domainAccentColor("intel"),
                fontWeight = FontWeight.SemiBold
            )
            beat.headline?.let { Text(it, fontSize = 15.sp, fontWeight = FontWeight.Bold, color = TextPrimary, lineHeight = 20.sp) }
            beat.body?.takeIf { it.isNotBlank() }?.let {
                Spacer(Modifier.height(4.dp))
                Text(it, fontSize = 14.sp, color = TextSecondary, lineHeight = 20.sp, maxLines = 6, overflow = TextOverflow.Ellipsis)
            }
            beat.leadEntryId?.let { id ->
                TextButton(onClick = { onOpen(id) }, contentPadding = PaddingValues(0.dp)) {
                    Text("Read: " + (titles[id] ?: "the lead article"), maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
        }
    }
}

@Composable
private fun MemberRow(member: ThreadMember, nested: Boolean, onClick: () -> Unit) {
    // A re-report sits indented under the article it repeats.
    CardSurface(modifier = Modifier.padding(start = if (nested) 20.dp else 0.dp, top = 4.dp, bottom = 4.dp).clip(RoundedCornerShape(12.dp)).clickable(onClick = onClick)) {
        Column(Modifier.padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (!member.isRead) {
                    Box(Modifier.size(8.dp).background(CyberBlue, CircleShape))
                    Spacer(Modifier.width(7.dp))
                }
                Text(
                    member.source ?: member.feedTitle ?: "",
                    fontSize = 12.sp, color = TextSecondary, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f)
                )
                when (member.role) {
                    "origin" -> Pill("First to report", ThemeEngine.domainAccentColor("intel"))
                    "echo" -> Pill("Re-report", TextMuted)
                    else -> Unit
                }
                member.priorityScore?.takeIf { it > 0 }?.let { Spacer(Modifier.width(6.dp)); ScoreBadge(it) }
            }
            Spacer(Modifier.height(4.dp))
            Text(
                member.title,
                fontSize = 14.sp,
                fontWeight = if (member.isRead) FontWeight.Medium else FontWeight.Bold,
                color = if (member.isRead) TextSecondary else TextPrimary,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis
            )
            Text(DateUtils.formatRelativeTime(member.publishedAt), fontSize = 12.sp, color = TextMuted)
        }
    }
}
