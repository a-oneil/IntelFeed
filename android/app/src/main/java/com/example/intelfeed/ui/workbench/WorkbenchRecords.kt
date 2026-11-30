package com.example.intelfeed.ui.workbench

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
import com.example.intelfeed.ui.components.Pill
import com.example.intelfeed.ui.entity.EntityRef
import com.example.intelfeed.ui.reader.ReaderFontSize
import com.example.intelfeed.util.ExternalLinks
import com.example.intelfeed.util.MarkdownText
import com.example.intelfeed.util.ShareSheet
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import retrofit2.HttpException

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ThreatCard(
    threat: BoardThreat, busy: Boolean, onState: (String) -> Unit, onOpenEntity: (EntityRef) -> Unit,
    onOpenThread: (String, String?) -> Unit, onOpenEntry: (String) -> Unit, onHuntPack: () -> Unit
) {
    var menu by remember { mutableStateOf(false) }
    val type = EntityType.fromKey(threat.entityType)
    val story = threat.isStory || threat.entityType == "story"
    CardSurface {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(threat.label, modifier = Modifier.weight(1f), color = TextPrimary, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                Column {
                    IconButton(onClick = { menu = true }, enabled = !busy) {
                        Icon(Icons.Default.MoreVert, contentDescription = "Change state for ${threat.label}", tint = TextSecondary)
                    }
                    DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                        listOf("tracked" to "Track", "handled" to "Mark handled", "muted" to "Dismiss", "open" to "Reopen")
                            .filter { it.first != threat.state }.forEach { (state, label) ->
                                DropdownMenuItem(text = { Text(label) }, onClick = { menu = false; onState(state) })
                            }
                    }
                }
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Pill(type?.label ?: "Story", CyberBlue)
                Pill(threat.state.replaceFirstChar { it.uppercase() }, TextSecondary)
                if (threat.isKev) Pill("CISA KEV", CyberAmber)
                if (threat.inStack) Pill("In your stack", CyberAmber)
            }
            (threat.brief?.takeIf { it.isNotBlank() } ?: threat.headline?.title)?.let { Text(it, color = TextSecondary, maxLines = 4, overflow = TextOverflow.Ellipsis) }
            Text("${threat.stories} ${if (threat.stories == 1) "story" else "stories"} · ${threat.attention} ${if (threat.attention == 1) "source" else "sources"}",
                fontSize = 12.sp, color = TextMuted)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                if (!story && type != null) TextButton(onClick = { onOpenEntity(EntityRef(type, threat.entityKey, threat.label)) }) { Text("Profile") }
                val slug = threat.threadSlug ?: threat.entityKey.takeIf { story }
                if (slug != null) TextButton(onClick = { onOpenThread(slug, threat.threadTitle ?: threat.label) }) { Text("Story") }
                threat.headline?.entryId?.let { id -> TextButton(onClick = { onOpenEntry(id) }) { Text("Lead article") } }
                if (!story && threat.entityType in setOf("threat_actor", "malware", "cve")) {
                    TextButton(onClick = onHuntPack) { Text("Hunt pack") }
                }
                threat.mergedFrom.forEach { entity ->
                    EntityType.fromKey(entity.entityType)?.let { foldedType ->
                        TextButton(onClick = { onOpenEntity(EntityRef(foldedType, entity.entityKey, entity.label)) }) { Text(entity.label) }
                    }
                }
            }
        }
    }
}

@Composable
fun ReportCard(report: IntelReport, onOpen: () -> Unit) {
    CardSurface(Modifier.clickable(onClick = onOpen)) {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(report.title, color = TextPrimary, fontSize = 16.sp, fontWeight = FontWeight.Bold)
            Text("${report.tlp} · ${report.status} · v${report.version}", color = CyberBlue, fontSize = 13.sp)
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
                Text("${report.tlp} · ${report.status} · v${report.version}", color = CyberBlue)
                if (serverUrl.isNotBlank()) {
                    TextButton(onClick = { ExternalLinks.openWorkbenchRecord(context, serverUrl, "report", report.id) }) {
                        Text("Open web editor")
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
                    }) { Text("Share public link") }
                }
                // The server only tells you about your own link, but an admin's revoke removes everyone's.
                if (hasPublicLink || isAdmin) {
                    TextButton(enabled = !checkingLink && !sharing, onClick = { confirmRevoke = true }) { Text("Revoke public link") }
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
            title = { Text("Revoke public link?") },
            text = { Text(if (isAdmin) "All public links to this report will stop working."
                else "People who have your link will lose access through it.") },
            confirmButton = {
                TextButton(onClick = {
                    confirmRevoke = false
                    sharing = true
                    shareError = null
                    scope.launch {
                        repository.revokeReportShare(report.id).fold(
                            { hasPublicLink = false },
                            { shareError = if ((it as? HttpException)?.code() == 404) "This report has no active public links."
                                else ErrorText.describe(it) })
                        sharing = false
                    }
                }) { Text("Revoke") }
            },
            dismissButton = { TextButton(onClick = { confirmRevoke = false }) { Text("Cancel") } }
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
            note.url?.let { url -> TextButton(onClick = { ExternalLinks.openInBrowser(context, url) }) { Text("Open source link") } }
        }
    }
}

@Composable
fun ReviewCard(row: WorkbenchRow.Review, onEntity: (EntityRef) -> Unit, onEntry: (String) -> Unit, onEvidence: (String) -> Unit) {
    CardSurface {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(row.action.replace('_', ' ').replaceFirstChar { it.uppercase() }, color = CyberBlue, fontSize = 13.sp)
            Text(row.title, color = TextPrimary, fontWeight = FontWeight.Bold)
            row.description?.let { Text(it, color = TextSecondary) }
            val details = listOfNotNull(row.source?.replace('_', ' '), row.confidence?.let { "$it confidence" },
                row.appliedBy?.let { "Applied by ${it.replace('_', ' ')}" })
            if (details.isNotEmpty()) Text(details.joinToString(" · "), color = TextMuted, fontSize = 13.sp)
            row.entity?.let { ref -> TextButton(onClick = { onEntity(ref) }) { Text("Open profile") } }
            row.entryId?.let { id -> TextButton(onClick = { onEntry(id) }) { Text(row.entryTitle?.ifBlank { null } ?: "Read source article") } }
            row.relationshipId?.let { id -> TextButton(onClick = { onEvidence(id) }) { Text("Evidence and reviews") } }
        }
    }
}
