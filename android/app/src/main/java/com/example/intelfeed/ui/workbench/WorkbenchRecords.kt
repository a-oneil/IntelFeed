package com.example.intelfeed.ui.workbench

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import com.example.intelfeed.theme.CyberGreen
import com.example.intelfeed.theme.SlateDark600
import com.example.intelfeed.theme.SlateDark700
import com.example.intelfeed.theme.SlateDark900
import com.example.intelfeed.theme.ThemeEngine
import com.example.intelfeed.ui.components.color
import java.util.Locale
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.intelfeed.data.model.BoardThreat
import com.example.intelfeed.data.model.EntityType
import com.example.intelfeed.data.model.IntelReport
import com.example.intelfeed.data.model.TelemetryNote
import com.example.intelfeed.data.repository.IntelFeedRepository
import com.example.intelfeed.theme.CyberAmber
import com.example.intelfeed.theme.CyberBlue
import com.example.intelfeed.theme.SlateDark800
import com.example.intelfeed.theme.TextMuted
import com.example.intelfeed.theme.TextPrimary
import com.example.intelfeed.theme.TextSecondary
import com.example.intelfeed.ui.ErrorText
import com.example.intelfeed.ui.components.ArticleContent
import com.example.intelfeed.ui.components.CardSurface
import com.example.intelfeed.ui.components.ErrorState
import com.example.intelfeed.ui.components.InlineLoading
import com.example.intelfeed.ui.entity.EntityRef
import com.example.intelfeed.util.DateUtils
import com.example.intelfeed.ui.i18n.LocalStrings
import com.example.intelfeed.ui.i18n.tr
import com.example.intelfeed.ui.reader.ReaderFontSize
import com.example.intelfeed.util.ExternalLinks
import com.example.intelfeed.util.MarkdownText
import com.example.intelfeed.util.ShareSheet
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import retrofit2.HttpException

/** A threat on the board: what it is, why it is on the board, and buttons for the next state, the hunt pack and the reporting. The ⋮ menu has every other state. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ThreatCard(
    threat: BoardThreat, busy: Boolean, onState: (String) -> Unit, onOpenEntity: (EntityRef) -> Unit,
    onOpenThread: (String, String?) -> Unit, onOpenEntry: (String) -> Unit, onHuntPack: () -> Unit
) {
    var menu by remember { mutableStateOf(false) }
    val type = EntityType.fromKey(threat.entityType)
    val story = threat.isStory || threat.entityType == "story"
    val typeColor = type?.color() ?: ThemeEngine.domainAccentColor("ai")
    // The button for the usual next step: track an open threat, close a tracked one, reopen a handled one.
    val next = when (threat.state) {
        "open" -> "tracked" to "Track"
        "tracked" -> "handled" to "Mark handled"
        else -> "open" to "Reopen"
    }
    Column(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(SlateDark800)
            .border(1.dp, SlateDark700, RoundedCornerShape(16.dp))
            .padding(start = 14.dp, end = 4.dp, top = 8.dp, bottom = 14.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.weight(1f)) {
                ThreatBadge(tr(type?.label ?: "Story").uppercase(Locale.getDefault()), typeColor)
                if (threat.isKev) ThreatBadge("CISA KEV", CyberAmber)
                if (threat.inStack) ThreatBadge(tr("In your stack"), CyberAmber)
                if (threat.state == "tracked") ThreatBadge(tr("Tracked"), CyberGreen)
                if (threat.state == "handled") ThreatBadge(tr("Handled"), TextMuted)
                if (threat.state == "muted") ThreatBadge(tr("Dismissed"), TextMuted)
            }
            Box {
                IconButton(onClick = { menu = true }, enabled = !busy) {
                    Icon(Icons.Default.MoreVert, contentDescription = tr("Change state for {0}", threat.label), tint = TextMuted)
                }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    listOf("tracked" to "Track", "handled" to "Mark handled", "muted" to "Dismiss", "open" to "Reopen")
                        .filter { it.first != threat.state && it.first != next.first }.forEach { (state, label) ->
                            DropdownMenuItem(text = { Text(tr(label)) }, onClick = { menu = false; onState(state) })
                        }
                }
            }
        }
        Column(Modifier.padding(end = 10.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(threat.label, color = TextPrimary, fontSize = 17.sp, fontWeight = FontWeight.Bold)
            (threat.brief?.takeIf { it.isNotBlank() } ?: threat.headline?.title)?.let {
                Text(it, color = TextSecondary, fontSize = 14.sp, lineHeight = 20.sp, maxLines = 3, overflow = TextOverflow.Ellipsis)
            }
            Text(tr(if (threat.stories == 1) "{0} story" else "{0} stories", threat.stories) + " · " +
                tr(if (threat.attention == 1) "{0} source" else "{0} sources", threat.attention),
                fontSize = 12.sp, color = TextMuted)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                ThreatButton(tr(next.second), primary = true, enabled = !busy) { onState(next.first) }
                if (!story && threat.entityType in setOf("threat_actor", "malware", "cve")) ThreatButton(tr("Hunt pack"), onClick = onHuntPack)
                if (!story && type != null) ThreatButton(tr("Profile")) { onOpenEntity(EntityRef(type, threat.entityKey, threat.label)) }
                val slug = threat.threadSlug ?: threat.entityKey.takeIf { story }
                if (slug != null) ThreatButton(tr("Story")) { onOpenThread(slug, threat.threadTitle ?: threat.label) }
                threat.headline?.entryId?.let { id -> ThreatButton(tr("Lead article")) { onOpenEntry(id) } }
                threat.mergedFrom.forEach { entity ->
                    EntityType.fromKey(entity.entityType)?.let { foldedType ->
                        ThreatButton(entity.label) { onOpenEntity(EntityRef(foldedType, entity.entityKey, entity.label)) }
                    }
                }
            }
        }
    }
}

@Composable
private fun ThreatBadge(label: String, color: Color) {
    Text(
        label,
        fontSize = 11.sp,
        fontWeight = FontWeight.Bold,
        color = color,
        modifier = Modifier.clip(RoundedCornerShape(6.dp)).background(color.copy(alpha = 0.15f)).padding(horizontal = 7.dp, vertical = 3.dp)
    )
}

@Composable
private fun ThreatButton(label: String, primary: Boolean = false, enabled: Boolean = true, onClick: () -> Unit) {
    val shape = RoundedCornerShape(18.dp)
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
            .heightIn(min = 36.dp)
            .clip(shape)
            .background(if (primary) CyberBlue else Color.Transparent)
            .border(1.dp, if (primary) CyberBlue else SlateDark600, shape)
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 14.dp)
    ) {
        Text(label, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = if (primary) SlateDark900 else TextSecondary, maxLines = 1)
    }
}

/** The server's lowercase status; English keeps it as sent. */
@Composable
private fun reportStatus(status: String): String =
    if (LocalStrings.current.language == "en") status else tr(status.replaceFirstChar { it.uppercase() })

@Composable
fun ReportCard(report: IntelReport, onOpen: () -> Unit) {
    CardSurface(Modifier.clickable(onClick = onOpen)) {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(report.title, color = TextPrimary, fontSize = 16.sp, fontWeight = FontWeight.Bold)
            Text("${report.tlp} · ${reportStatus(report.status)} · v${report.version}", color = CyberBlue, fontSize = 13.sp)
            report.summary?.takeIf { it.isNotBlank() }?.let { Text(it, color = TextSecondary, maxLines = 3, overflow = TextOverflow.Ellipsis) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ReportSheet(
    report: IntelReport, repository: IntelFeedRepository,
    // A ViewModel's scope, so closing the sheet or leaving the screen doesn't cancel a share or revoke halfway.
    scope: CoroutineScope,
    serverUrl: String, isAdmin: Boolean, onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val strings = LocalStrings.current
    var markdown by remember(report.id) { mutableStateOf<String?>(null) }
    var error by remember(report.id) { mutableStateOf<String?>(null) }
    var retry by remember { mutableIntStateOf(0) }
    var sharing by remember { mutableStateOf(false) }
    var shareError by remember { mutableStateOf<String?>(null) }
    var hasPublicLink by remember(report.id) { mutableStateOf(false) }
    var checkingLink by remember(report.id) { mutableStateOf(true) }
    var confirmRevoke by remember { mutableStateOf(false) }
    LaunchedEffect(report.id) {
        repository.hasReportShare(report.id).fold({ hasPublicLink = it }, { shareError = ErrorText.describe(it) })
        checkingLink = false
    }
    LaunchedEffect(report.id, retry) {
        error = null
        repository.getReportMarkdown(report.id).fold({ markdown = it }, { error = ErrorText.describe(it) })
    }
    ModalBottomSheet(onDismissRequest = onDismiss, containerColor = SlateDark800,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        LazyColumn(Modifier.fillMaxWidth().padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            item {
                Text("${report.tlp} · ${reportStatus(report.status)} · v${report.version}", color = CyberBlue)
                if (serverUrl.isNotBlank()) {
                    TextButton(onClick = { ExternalLinks.openWorkbenchRecord(context, serverUrl, "report", report.id) }) {
                        Text(tr("Open web editor"))
                    }
                }
                if (report.allowsPublicLink) {
                    TextButton(enabled = !checkingLink && !sharing, onClick = {
                        sharing = true
                        shareError = null
                        scope.launch {
                            repository.shareReport(report).fold(
                                { hasPublicLink = true; ShareSheet.shareText(context, it, report.title) },
                                { shareError = ErrorText.describe(it) })
                            sharing = false
                        }
                    }) { Text(tr("Share public link")) }
                }
                // The server only tells you about your own link, but an admin's revoke removes everyone's.
                if (hasPublicLink || isAdmin) {
                    TextButton(enabled = !checkingLink && !sharing, onClick = { confirmRevoke = true }) { Text(tr("Revoke public link")) }
                }
                shareError?.let { Text(it, color = CyberAmber) }
            }
            item {
                val body = markdown
                when {
                    error != null -> ErrorState(error.orEmpty(), onRetry = { retry++ })
                    body == null -> InlineLoading()
                    else -> ArticleContent(remember(body, serverUrl) { MarkdownText.parse(body, serverUrl) }, ReaderFontSize.MEDIUM,
                        onLinkClick = { ExternalLinks.openInBrowser(context, it) }, modifier = Modifier.padding(bottom = 24.dp))
                }
            }
        }
    }
    if (confirmRevoke) {
        AlertDialog(
            onDismissRequest = { confirmRevoke = false },
            title = { Text(tr("Revoke public link?")) },
            text = { Text(tr(if (isAdmin) "All public links to this report will stop working."
                else "People who have your link will lose access through it.")) },
            confirmButton = {
                TextButton(onClick = {
                    confirmRevoke = false
                    sharing = true
                    shareError = null
                    scope.launch {
                        repository.revokeReportShare(report.id).fold(
                            { hasPublicLink = false },
                            { shareError = if ((it as? HttpException)?.code() == 404) strings.tr("This report has no active public links.")
                                else ErrorText.describe(it) })
                        sharing = false
                    }
                }) { Text(tr("Revoke")) }
            },
            dismissButton = { TextButton(onClick = { confirmRevoke = false }) { Text(tr("Cancel")) } }
        )
    }
}

@Composable
fun TelemetryNoteCard(note: TelemetryNote) {
    val context = LocalContext.current
    CardSurface {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(note.sourceName, color = CyberBlue, fontSize = 13.sp)
            note.pageTitle?.let { Text(it, color = TextPrimary, fontWeight = FontWeight.Bold) }
            SelectionContainer {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    note.quote?.let { Text("“$it”", color = TextSecondary) }
                    note.content?.let { Text(it, color = TextPrimary) }
                }
            }
            val byline = listOfNotNull(note.username, note.createdAt?.take(10)).joinToString(" · ")
            if (byline.isNotEmpty()) Text(byline, color = TextMuted, fontSize = 12.sp)
            note.url?.let { url -> TextButton(onClick = { ExternalLinks.openInBrowser(context, url) }) { Text(tr("Open source link")) } }
        }
    }
}

/** A note on the Notes page. Tapping opens what it is attached to: the article, or the entity's profile. */
@Composable
fun UserNoteCard(row: WorkbenchRow.UserNote, onEntry: (String) -> Unit, onEntity: (EntityRef) -> Unit) {
    val open: (() -> Unit)? = row.entryId?.let { id -> { onEntry(id) } } ?: row.entity?.let { ref -> { onEntity(ref) } }
    CardSurface(modifier = if (open != null) Modifier.clip(RoundedCornerShape(12.dp)).clickable(onClick = open) else Modifier) {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            val context = listOfNotNull(if (row.pinned) tr("Pinned") else null, row.context).joinToString(" · ")
            if (context.isNotEmpty()) Text(context, color = CyberBlue, fontSize = 13.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
            row.title?.let { Text(it, color = TextPrimary, fontWeight = FontWeight.Bold) }
            if (row.body.isNotBlank()) Text(row.body, color = TextSecondary, maxLines = 8, overflow = TextOverflow.Ellipsis)
            val byline = listOfNotNull(row.author, DateUtils.formatRelativeTime(row.updatedAt).takeIf { it.isNotBlank() }).joinToString(" · ")
            if (byline.isNotEmpty()) Text(byline, color = TextMuted, fontSize = 12.sp)
        }
    }
}

@Composable
fun ReviewCard(row: WorkbenchRow.Review, onEntity: (EntityRef) -> Unit, onEntry: (String) -> Unit, onEvidence: (String) -> Unit) {
    CardSurface {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(row.action.replace('_', ' ').replaceFirstChar { it.uppercase() }, color = CyberBlue, fontSize = 13.sp)
            Text(row.title, color = TextPrimary, fontWeight = FontWeight.Bold)
            (row.duplicateOf?.let { tr("Possible duplicate of {0}", it) } ?: row.description)?.let { Text(it, color = TextSecondary) }
            val details = listOfNotNull(row.source?.replace('_', ' '), row.confidence?.let { tr("{0} confidence", it) },
                row.appliedBy?.let { tr("Applied by {0}", it.replace('_', ' ')) })
            if (details.isNotEmpty()) Text(details.joinToString(" · "), color = TextMuted, fontSize = 13.sp)
            row.entity?.let { ref -> TextButton(onClick = { onEntity(ref) }) { Text(tr("Open profile")) } }
            row.entryId?.let { id -> TextButton(onClick = { onEntry(id) }) { Text(row.entryTitle?.ifBlank { null } ?: tr("Read source article")) } }
            row.relationshipId?.let { id -> TextButton(onClick = { onEvidence(id) }) { Text(tr("Evidence and reviews")) } }
        }
    }
}
