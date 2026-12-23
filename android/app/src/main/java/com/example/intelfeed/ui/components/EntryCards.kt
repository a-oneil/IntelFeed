package com.example.intelfeed.ui.components

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.clickable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Layers
import androidx.compose.material.icons.automirrored.filled.VolumeUp
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.DoneAll
import androidx.compose.material.icons.filled.Bookmark
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.RadioButtonUnchecked
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import com.example.intelfeed.data.model.DailySummary
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import coil.compose.AsyncImage
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.intelfeed.data.model.EntityType
import com.example.intelfeed.data.model.EntryIntelCounts
import com.example.intelfeed.data.model.EntryItem
import com.example.intelfeed.data.model.StoryThread
import com.example.intelfeed.theme.CyberAmber
import com.example.intelfeed.theme.CyberBlue
import com.example.intelfeed.theme.CyberGreen
import com.example.intelfeed.theme.CyberOrange
import com.example.intelfeed.theme.CyberRed
import com.example.intelfeed.theme.SlateDark700
import com.example.intelfeed.theme.SlateDark800
import com.example.intelfeed.theme.SlateDark900
import com.example.intelfeed.theme.TextMuted
import com.example.intelfeed.theme.TextPrimary
import com.example.intelfeed.theme.TextSecondary
import com.example.intelfeed.theme.ThemeEngine
import com.example.intelfeed.util.DateUtils
import com.example.intelfeed.util.HtmlText
import java.util.Locale
import com.example.intelfeed.ui.reader.ReaderFontSize
import com.example.intelfeed.util.MarkdownText
import com.example.intelfeed.data.model.DayIntel
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.foundation.layout.widthIn
import androidx.compose.ui.draw.drawBehind
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.horizontalScroll

/** Priority score color bands. Scores run 0–10, ranked against the last 30 days (9 ≈ top 5%, 10 = top 1%), and the Radar threshold sits around 8. Red and orange match the web app's high/medium bands (frontend/src/utils/signalBand.ts). */
fun scoreColor(score: Double): Color = when {
    score >= 9.5 -> CyberRed
    score >= 8.5 -> CyberOrange
    score >= 7 -> ThemeEngine.severityColor("medium")
    else -> ThemeEngine.severityColor("info")
}

fun signalFamilyColor(family: String?): Color = when (family?.lowercase()) {
    "novelty" -> ThemeEngine.domainAccentColor("dash")
    "coverage" -> ThemeEngine.severityColor("info")
    "severity" -> ThemeEngine.severityColor("high")
    "interest" -> ThemeEngine.severityColor("low")
    "content" -> ThemeEngine.severityColor("medium")
    else -> TextSecondary
}


/** Readable names for the signal engine's types; unknown ones are humanized ("novel_entity" -> "Novel entity"). */
fun signalLabel(type: String): String = when (type) {
    "pir_match" -> "PIR match"
    "kev_added" -> "Added to KEV"
    "new_cve" -> "New CVE"
    "epss_jump" -> "EPSS jump"
    "epss_high" -> "High EPSS"
    "critical_cvss" -> "Critical CVSS"
    "weaponized_poc" -> "Weaponized PoC"
    "feed_echo" -> "Re-report"
    else -> type.replace('_', ' ').replaceFirstChar { it.titlecase(Locale.US) }
}

@Composable
fun ScoreBadge(score: Double, modifier: Modifier = Modifier) {
    val color = scoreColor(score)
    Surface(color = color.copy(alpha = 0.16f), shape = RoundedCornerShape(6.dp), modifier = modifier) {
        Text(
            text = String.format(Locale.US, "%.1f", score),
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            color = color,
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp)
        )
    }
}

/** List items only carry the signal type; the family comes from the engine's fixed grouping. */
fun familyOf(type: String): String? = when (type) {
    "novel_entity", "new_cve", "entity_resurgence", "new_pairing", "scoop" -> "novelty"
    "source_convergence", "under_reported", "feed_echo" -> "coverage"
    "kev_added", "epss_jump", "epss_high", "weaponized_poc", "critical_cvss" -> "severity"
    "pir_match", "correlation_event", "watchlist" -> "interest"
    "detection_content", "research_depth" -> "content"
    else -> null
}

/** An article row: unread dot, source and age, the score, a two-line title and the intel line. Tap opens it; long-press runs [onLongClick] (the feed's action sheet). In [selectionMode] a tap toggles selection instead. */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun EntryRow(
    entry: EntryItem,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    onLongClick: (() -> Unit)? = null,
    selectionMode: Boolean = false,
    selected: Boolean = false,
    // Settings › Feed rows: the summary's first two lines under the title.
    showSnippet: Boolean = false,
    // The web list's intel badges for this article (POST /api/entries/intel-counts), if loaded.
    intel: EntryIntelCounts? = null
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .background(if (selected) CyberBlue.copy(alpha = 0.12f) else SlateDark900)
            .combinedClickable(
                onClick = onClick,
                onLongClick = onLongClick,
                onLongClickLabel = if (onLongClick != null) "More actions" else null
            )
            .semantics {
                stateDescription = buildString {
                    append(if (entry.isRead) "Read" else "Unread")
                    if (entry.isStarred) append(", starred")
                    if (entry.isBookmarked) append(", bookmarked")
                    if (selectionMode) append(if (selected) ", selected" else ", not selected")
                }
            }
            .padding(horizontal = 16.dp, vertical = 14.dp)
            .alpha(if (entry.isEcho && entry.isRead) 0.7f else 1f)
    ) {
        RowMarker(unread = !entry.isRead, selectionMode = selectionMode, selected = selected)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                val source = listOfNotNull(
                    entry.feedTitle?.takeIf { it.isNotBlank() },
                    DateUtils.formatRelativeTime(entry.publishedAt).takeIf { it.isNotBlank() }
                ).joinToString(" · ")
                Text(
                    text = source,
                    fontSize = 12.sp,
                    color = TextMuted,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                if (entry.isEcho) {
                    Spacer(Modifier.width(6.dp))
                    Pill("Re-report", TextMuted)
                }
                if (entry.isStarred) {
                    Spacer(Modifier.width(6.dp))
                    Icon(Icons.Filled.Star, contentDescription = null, tint = CyberAmber, modifier = Modifier.size(13.dp))
                }
                if (entry.isBookmarked) {
                    Spacer(Modifier.width(4.dp))
                    Icon(Icons.Filled.Bookmark, contentDescription = null, tint = CyberBlue, modifier = Modifier.size(13.dp))
                }
                entry.priorityScore?.takeIf { it > 0 }?.let {
                    Spacer(Modifier.width(8.dp))
                    ScoreBadge(it)
                }
            }
            Spacer(Modifier.height(4.dp))
            Text(
                text = entry.displayTitle,
                fontSize = 15.sp,
                fontWeight = if (!entry.isRead) FontWeight.SemiBold else FontWeight.Medium,
                color = if (!entry.isRead) TextPrimary else TextMuted,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                lineHeight = 21.sp
            )
            if (showSnippet && !entry.summary.isNullOrBlank()) {
                val snippet = remember(entry.summary) { HtmlText.toSnippet(entry.summary) }
                if (snippet.isNotBlank()) {
                    Spacer(Modifier.height(4.dp))
                    Text(snippet, fontSize = 13.sp, color = TextMuted, maxLines = 2, overflow = TextOverflow.Ellipsis, lineHeight = 18.sp)
                }
            }
            if (intel != null) IntelCueRow(intel, dimmed = entry.isRead)
        }
    }
}

/** The left edge of a list row: the unread dot, or the selection circle while selecting. Keeps its width when empty so titles line up. */
@Composable
private fun RowMarker(unread: Boolean, selectionMode: Boolean, selected: Boolean) {
    Box(Modifier.padding(top = 4.dp).width(if (selectionMode) 18.dp else 8.dp), contentAlignment = Alignment.TopCenter) {
        when {
            selectionMode -> Icon(
                imageVector = if (selected) Icons.Filled.CheckCircle else Icons.Filled.RadioButtonUnchecked,
                contentDescription = null,
                tint = if (selected) CyberBlue else TextMuted,
                modifier = Modifier.size(18.dp)
            )
            unread -> Box(Modifier.padding(top = 2.dp).size(8.dp).background(CyberBlue, CircleShape))
        }
    }
}
/** How a cue is drawn, following the web's intel-line chip classes. */
enum class CueStyle { NORMAL, HIGH, STRONG, DASHED, DASHED_ITALIC }

/** One small cue on a card ("Qilin +1", "2 PIR", "3 TTPs", "KEV opportunity"); [description] is read by screen readers. [pirs] is set on the PIR cue, which opens the matched requirements. */
data class IntelCue(
    val text: String,
    val color: Color,
    val description: String,
    val style: CueStyle = CueStyle.NORMAL,
    val pirs: List<com.example.intelfeed.data.model.PirMatch> = emptyList(),
    // Entity cues (actors, malware, techniques, CVEs, rules) lead with a dot in their type's color.
    val dot: Boolean = false
)

// The web's --entity-pir, --severity-critical and --warning.
private val PirColor: Color
    get() = ThemeEngine.entityColor("pir")
private val CriticalRed: Color
    get() = ThemeEngine.severityColor("critical")
private val WarningColor: Color
    get() = ThemeEngine.severityColor("medium")

/** The web's PIR categories, in its order, with its --pir-* colors from `/api/themes/schema`. */
val PIR_CATEGORIES: List<Pair<String, Color>>
    get() = listOf(
        "tactical" to ThemeEngine.pirCategoryColor("tactical"),
        "operational" to ThemeEngine.pirCategoryColor("operational"),
        "technical" to ThemeEngine.pirCategoryColor("technical"),
        "strategic" to ThemeEngine.pirCategoryColor("strategic")
    )

/** The web list's intel line (IntelBadges), in its order: notes; the lead actor or malware (+ how many more) and the PIR matches; then TTPs, CVEs (stronger when the worst is high or critical) and rules; then the detection opportunity: "KEV opportunity" / "high-risk opportunity" when a KEV or high-risk CVE has no rule, else "detection opportunity" or "telemetry gap". */
fun intelCues(c: EntryIntelCounts): List<IntelCue> = buildList {
    if (c.notes > 0) add(IntelCue(if (c.notes == 1) "1 note" else "${c.notes} notes", TextSecondary, "${c.notes} analyst note${if (c.notes == 1) "" else "s"}"))
    val lead = c.actors.firstOrNull() ?: c.malware.firstOrNull()
    if (lead != null) {
        // The web adds the two counts (actor_count, malware_count) and shows the rest as +N.
        val all = (c.actorCount.takeIf { it > 0 } ?: c.actors.size) + (c.malwareCount.takeIf { it > 0 } ?: c.malware.size)
        val color = if (c.actors.isNotEmpty()) EntityType.THREAT_ACTOR.color() else EntityType.MALWARE.color()
        val kind = if (c.actors.isNotEmpty()) "Threat actor" else "Malware"
        add(IntelCue(if (all > 1) "$lead +${all - 1}" else lead, color, "$kind: " + (c.actors + c.malware).joinToString(", "), dot = true))
    }
    if (c.pirMatches.isNotEmpty()) {
        add(IntelCue("${c.pirMatches.size} PIR", PirColor,
            "Matches ${c.pirMatches.size} of your standing intelligence requirements: " + c.pirMatches.joinToString(", ") { it.title },
            pirs = c.pirMatches))
    }
    if (c.ttps > 0) add(IntelCue("${c.ttps} ${if (c.ttps == 1) "TTP" else "TTPs"}", EntityType.TTP.color(), "${c.ttps} MITRE ATT&CK technique${if (c.ttps == 1) "" else "s"}", dot = true))
    if (c.cves > 0) {
        val severity = c.cveMaxSeverity?.lowercase()
        val (color, style) = when (severity) {
            "critical" -> CriticalRed to CueStyle.STRONG
            "high" -> EntityType.CVE.color() to CueStyle.HIGH
            else -> EntityType.CVE.color() to CueStyle.NORMAL
        }
        add(IntelCue("${c.cves} ${if (c.cves == 1) "CVE" else "CVEs"}", color,
            "${c.cves} CVE${if (c.cves == 1) "" else "s"} referenced" + (severity?.let { ", worst severity $it" } ?: ""), style, dot = true))
    }
    if (c.rules > 0) add(IntelCue("${c.rules} ${if (c.rules == 1) "Rule" else "Rules"}", EntityType.RULE.color(), "${c.rules} detection rule${if (c.rules == 1) "" else "s"}", dot = true))
    val opportunity = c.detectionOpportunity ?: if (c.hasDetectionGap) "actionable_gap" else null
    when {
        c.hasDetectionGap && c.hasHighRiskCve && c.hasKevCve ->
            add(IntelCue("KEV opportunity", CriticalRed, "CISA KEV CVE (actively exploited) with no detection rules", CueStyle.STRONG))
        c.hasDetectionGap && c.hasHighRiskCve ->
            add(IntelCue("high-risk opportunity", WarningColor, "High-risk CVE with no detection rules", CueStyle.STRONG))
        opportunity == "actionable_gap" ->
            add(IntelCue("detection opportunity", WarningColor, "No detection rule exists for the observed TTPs or CVEs", CueStyle.DASHED))
        opportunity == "telemetry_gap" ->
            add(IntelCue("telemetry gap", TextSecondary, "Library rules exist, but their data sources aren't in your telemetry", CueStyle.DASHED_ITALIC))
    }
}

/** The intel line under a row's title: entity cues with a dot in their type's color, then the requirement and detection cues as colored text. [dimmed] mutes it on read rows. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun IntelCueRow(counts: EntryIntelCounts, dimmed: Boolean) {
    val cues = remember(counts, ThemeEngine.variables) { intelCues(counts) }
    if (cues.isEmpty()) return
    var pirSheet by remember { mutableStateOf<List<com.example.intelfeed.data.model.PirMatch>?>(null) }
    FlowRow(
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
        modifier = Modifier.padding(top = 8.dp).alpha(if (dimmed) 0.75f else 1f)
    ) {
        cues.forEach { cue ->
            val onClick: (() -> Unit)? = if (cue.pirs.isNotEmpty()) ({ pirSheet = cue.pirs }) else null
            IntelCueText(cue, onClick)
        }
    }
    pirSheet?.let { PirMatchesSheet(it, onDismiss = { pirSheet = null }) }
}

@Composable
private fun IntelCueText(cue: IntelCue, onClick: (() -> Unit)?) {
    val c = cue.color
    val badge = cue.style == CueStyle.STRONG && !cue.dot
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .heightIn(min = 20.dp)
            .then(if (onClick != null) Modifier.clip(RoundedCornerShape(4.dp)).clickable(onClickLabel = "Show matched requirements", onClick = onClick) else Modifier)
            .then(if (badge) Modifier.border(1.dp, c.copy(alpha = 0.55f), RoundedCornerShape(4.dp)).padding(horizontal = 5.dp) else Modifier)
            .semantics { contentDescription = cue.description }
    ) {
        if (cue.dot) {
            Box(Modifier.size(7.dp).background(c, CircleShape))
            Spacer(Modifier.width(5.dp))
        }
        Text(
            cue.text,
            fontSize = if (badge) 11.sp else 12.sp,
            color = if (cue.dot) androidx.compose.ui.graphics.lerp(TextPrimary, c, if (cue.style == CueStyle.STRONG) 0.6f else 0.15f) else c,
            fontWeight = if (badge || cue.style == CueStyle.STRONG) FontWeight.Bold else FontWeight.Medium,
            fontStyle = if (cue.style == CueStyle.DASHED_ITALIC) androidx.compose.ui.text.font.FontStyle.Italic else null,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.widthIn(max = 200.dp)
        )
        if (cue.pirs.isNotEmpty()) {
            Spacer(Modifier.width(5.dp))
            PirCategoryBar(cue.pirs)
        }
    }
}

/** The PIR chip's small bar: one segment per category, as wide as its share of the matches. */
@Composable
private fun PirCategoryBar(pirs: List<com.example.intelfeed.data.model.PirMatch>) {
    Row(Modifier.width(40.dp).height(5.dp).clip(RoundedCornerShape(2.dp)), horizontalArrangement = Arrangement.spacedBy(1.dp)) {
        PIR_CATEGORIES.forEach { (category, color) ->
            val n = pirs.count { it.category.equals(category, ignoreCase = true) }
            if (n > 0) Box(Modifier.weight(n.toFloat()).fillMaxHeight().background(color))
        }
    }
}

/** The web's PIR popover: the matched requirements by category, each with why it matched; tapping one searches `pir:"<title>"`. Uses [LocalIntelNavigation] for the search and the requirements page. */
@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
fun PirMatchesSheet(pirs: List<com.example.intelfeed.data.model.PirMatch>, onDismiss: () -> Unit) {
    val nav = LocalIntelNavigation.current
    androidx.compose.material3.ModalBottomSheet(onDismissRequest = onDismiss, containerColor = SlateDark800) {
        Column(
            Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .navigationBarsPadding()
                .padding(horizontal = 20.dp)
                .padding(bottom = 16.dp)
        ) {
            Text("Matches ${pirs.size} of your standing intelligence requirements", fontSize = 15.sp, fontWeight = FontWeight.Bold, color = TextPrimary)
            val known = PIR_CATEGORIES.map { it.first }
            val groups = PIR_CATEGORIES.map { (cat, color) -> Triple(cat, color, pirs.filter { it.category.equals(cat, ignoreCase = true) }) } +
                Triple("other", TextSecondary, pirs.filter { p -> known.none { it.equals(p.category, ignoreCase = true) } })
            groups.filter { it.third.isNotEmpty() }.forEach { (cat, color, items) ->
                Spacer(Modifier.height(12.dp))
                Text(cat.uppercase(Locale.US), fontSize = 11.sp, fontWeight = FontWeight.Bold, color = color)
                items.forEach { p ->
                    Column(
                        Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { onDismiss(); nav.searchQuery("pir:\"${p.title.replace("\"", "")}\"") }
                            .padding(vertical = 8.dp)
                    ) {
                        Text(p.title, fontSize = 14.sp, color = TextPrimary, fontWeight = FontWeight.Medium)
                        p.matchedOn?.takeIf { it.isNotBlank() }?.let { on ->
                            val how = when (p.matchType) { "entity" -> "entity"; "manual" -> "manual"; else -> "keyword" }
                            Text(listOfNotNull("$how: $on", p.relevance?.let { "$it relevance" }).joinToString(" · "), fontSize = 12.sp, color = TextMuted)
                        }
                    }
                }
            }
            Spacer(Modifier.height(10.dp))
            Text(
                "Requirements are yours to edit →",
                fontSize = 13.sp,
                color = CyberBlue,
                modifier = Modifier.clip(RoundedCornerShape(6.dp)).clickable { onDismiss(); nav.openRequirements() }.padding(vertical = 8.dp)
            )
        }
    }
}

/** App-level navigation the list cards' intel sheets need; provided in MainNavigation. */
class IntelNavigation(val searchQuery: (String) -> Unit = {}, val openRequirements: () -> Unit = {})

val LocalIntelNavigation = androidx.compose.runtime.staticCompositionLocalOf { IntelNavigation() }

/** Every grid card has this height, so the grid's boxes line up whatever is in them. */
private val GRID_CARD_HEIGHT = 300.dp

/** A magazine card for the grid layout: thumbnail when there is one, score, source, title, snippet and the intel line. Long-press opens the article's actions. */
@OptIn(ExperimentalFoundationApi::class, ExperimentalLayoutApi::class)
@Composable
fun EntryGridCard(
    entry: EntryItem,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    intel: EntryIntelCounts? = null,
    onLongClick: (() -> Unit)? = null,
    selectionMode: Boolean = false,
    selected: Boolean = false
) {
    val borderColor = if (selected) CyberBlue else SlateDark700.copy(alpha = 0.6f)
    val hasImage = !entry.imageUrl.isNullOrBlank()

    Surface(
        color = if (selected) CyberBlue.copy(alpha = 0.12f) else SlateDark800,
        shape = RoundedCornerShape(12.dp),
        modifier = modifier
            .fillMaxWidth()
            .height(GRID_CARD_HEIGHT)
            .border(if (selected) 2.dp else 1.dp, borderColor, RoundedCornerShape(12.dp))
            .clip(RoundedCornerShape(12.dp))
            .combinedClickable(
                onClick = onClick,
                onLongClick = onLongClick,
                onLongClickLabel = if (onLongClick != null) "More actions" else null
            )
            .semantics {
                stateDescription = buildString {
                    append(if (entry.isRead) "Read" else "Unread")
                    if (entry.isStarred) append(", starred")
                    if (entry.isBookmarked) append(", bookmarked")
                    if (selectionMode) append(if (selected) ", selected" else ", not selected")
                }
            }
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .alpha(if (entry.isEcho && entry.isRead) 0.7f else 1f)
        ) {
            // Thumbnail, or a gradient header when there is no image
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(if (hasImage) 110.dp else 36.dp)
                    .background(
                        Brush.verticalGradient(
                            listOf(
                                SlateDark700.copy(alpha = 0.7f),
                                SlateDark800
                            )
                        )
                    )
            ) {
                if (hasImage) {
                    AsyncImage(
                        model = entry.imageUrl,
                        contentDescription = null,
                        contentScale = ContentScale.Crop,
                        modifier = Modifier
                            .fillMaxSize()
                            .clip(RoundedCornerShape(topStart = 12.dp, topEnd = 12.dp))
                    )
                    // Scrim gradient over image bottom
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .background(
                                Brush.verticalGradient(
                                    listOf(Color.Transparent, Color.Black.copy(alpha = 0.6f))
                                )
                            )
                    )
                }

                // Top badges row (selection checkbox, unread dot, priority score)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 8.dp, vertical = 6.dp)
                        .align(Alignment.TopStart),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (selectionMode) {
                        Surface(
                            color = SlateDark900.copy(alpha = 0.85f),
                            shape = CircleShape,
                            modifier = Modifier.size(24.dp)
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(
                                    imageVector = if (selected) Icons.Filled.CheckCircle else Icons.Filled.RadioButtonUnchecked,
                                    contentDescription = null,
                                    tint = if (selected) CyberBlue else TextMuted,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                        }
                    } else if (!entry.isRead) {
                        Box(
                            Modifier
                                .size(8.dp)
                                .background(CyberBlue, CircleShape)
                        )
                    }

                    Spacer(Modifier.weight(1f))

                    entry.priorityScore?.takeIf { it > 0 }?.let {
                        ScoreBadge(it)
                    }
                }

                // If image exists, display source & relative time over the bottom scrim
                if (hasImage) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 8.dp, vertical = 6.dp)
                            .align(Alignment.BottomStart),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        val source = entry.feedTitle?.takeIf { it.isNotBlank() }
                        if (source != null) {
                            Text(
                                text = source,
                                fontSize = 11.sp,
                                color = TextPrimary,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f, fill = false)
                            )
                        }
                        Spacer(Modifier.weight(1f))
                        Text(
                            DateUtils.formatRelativeTime(entry.publishedAt),
                            fontSize = 11.sp,
                            color = TextMuted,
                            maxLines = 1
                        )
                    }
                }
            }

            // Card Body Content
            Column(modifier = Modifier.padding(start = 10.dp, end = 10.dp, top = 8.dp, bottom = 4.dp)) {
                // When there is no image, show source and relative time here
                if (!hasImage) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                        val source = entry.feedTitle?.takeIf { it.isNotBlank() }
                        if (source != null) {
                            Text(
                                text = source,
                                fontSize = 11.sp,
                                color = CyberBlue,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f, fill = false)
                            )
                        }
                        Spacer(Modifier.weight(1f))
                        Text(
                            DateUtils.formatRelativeTime(entry.publishedAt),
                            fontSize = 11.sp,
                            color = TextMuted,
                            maxLines = 1
                        )
                    }
                    Spacer(Modifier.height(4.dp))
                }

                // Title
                Text(
                    text = entry.displayTitle,
                    fontSize = 13.5.sp,
                    fontWeight = if (!entry.isRead) FontWeight.Bold else FontWeight.Medium,
                    color = if (!entry.isRead) TextPrimary else TextSecondary,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis,
                    lineHeight = 18.sp
                )

                // Snippet
                if (!entry.summary.isNullOrBlank()) {
                    val snippet = remember(entry.summary) { HtmlText.toSnippet(entry.summary) }
                    if (snippet.isNotBlank()) {
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = snippet,
                            fontSize = 11.5.sp,
                            color = TextMuted,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            lineHeight = 15.sp
                        )
                    }
                }

                // The web's magazine cards carry the same intel line as its list rows.
                if (intel != null) IntelCueRow(intel, dimmed = entry.isRead)

                Spacer(Modifier.height(10.dp))
            }
        }
    }
}

/** The web's story kicker: a stack icon and "Story" in the intel accent, where an article shows its feed name. */
@Composable
private fun StoryKicker(fontSize: androidx.compose.ui.unit.TextUnit = 12.sp) {
    val intel = ThemeEngine.domainAccentColor("intel")
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(Icons.Default.Layers, contentDescription = null, tint = intel, modifier = Modifier.size(14.dp))
        Spacer(Modifier.width(5.dp))
        Text("STORY", fontSize = fontSize, fontWeight = FontWeight.SemiBold, letterSpacing = 0.9.sp, color = intel, maxLines = 1)
    }
}

/** "41 outlets · 73 articles · 6 new": the story's signal line under its title. */
private fun storyStats(thread: StoryThread): String = listOfNotNull(
    thread.sourceCount.takeIf { it > 0 }?.let { "$it ${if (it == 1) "outlet" else "outlets"}" },
    thread.entryCount.takeIf { it > 0 }?.let { "$it ${if (it == 1) "article" else "articles"}" },
    thread.unreadCount.takeIf { it > 0 }?.let { "$it new" }
).joinToString(" · ")

/**
 * A story in the grid: built like an article card ([EntryGridCard]), as on the web. "Story" stands where the feed
 * name goes and "updated …" where the date goes; with no image, its summary shows. Two offset edges under the card
 * show it holds several articles. Opens the story.
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun StoryGridCard(
    title: String,
    thread: StoryThread,
    score: Double?,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val unread = thread.unreadCount > 0
    val edge = SlateDark700.copy(alpha = 0.6f)
    val shape = RoundedCornerShape(12.dp)
    Column(modifier.fillMaxWidth().height(GRID_CARD_HEIGHT), horizontalAlignment = Alignment.CenterHorizontally) {
        Surface(
            color = SlateDark800,
            shape = shape,
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .border(1.dp, edge, shape)
                .clip(shape)
                .combinedClickable(onClick = onClick)
                .semantics { contentDescription = "Story: $title, ${thread.sourceCount} outlets, ${thread.unreadCount} unread" }
        ) {
            Column(Modifier.padding(start = 12.dp, end = 12.dp, top = 12.dp, bottom = 10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    if (unread) {
                        Box(Modifier.size(8.dp).background(CyberBlue, CircleShape))
                        Spacer(Modifier.width(6.dp))
                    }
                    StoryKicker(fontSize = 11.sp)
                    Spacer(Modifier.weight(1f))
                    DateUtils.formatRelativeTime(thread.lastSeen).takeIf { it.isNotBlank() }?.let {
                        Text(it, fontSize = 11.sp, color = TextMuted, maxLines = 1)
                    }
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    text = title,
                    fontSize = 13.5.sp,
                    fontWeight = if (unread) FontWeight.Bold else FontWeight.Medium,
                    color = if (unread) TextPrimary else TextSecondary,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis,
                    lineHeight = 18.sp
                )
                thread.summary?.takeIf { it.isNotBlank() }?.let {
                    Spacer(Modifier.height(6.dp))
                    Text(it, fontSize = 12.sp, color = TextSecondary, maxLines = 4, overflow = TextOverflow.Ellipsis, lineHeight = 16.sp)
                }
                Spacer(Modifier.weight(1f))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    score?.takeIf { it > 0 }?.let { ScoreBadge(it); Spacer(Modifier.width(8.dp)) }
                    Text(storyStats(thread), fontSize = 12.sp, color = TextMuted, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
        }
        // The stacked edges: two narrower card bottoms peeking out below, in the card's own border color.
        StackEdge(widthFraction = 0.95f, edge = edge)
        StackEdge(widthFraction = 0.90f, edge = edge)
    }
}

@Composable
private fun StackEdge(widthFraction: Float, edge: Color) {
    Box(
        Modifier
            .fillMaxWidth(widthFraction)
            .height(5.dp)
            .drawBehind {
                val stroke = 1.dp.toPx()
                val r = 8.dp.toPx()
                val path = androidx.compose.ui.graphics.Path().apply {
                    moveTo(stroke / 2, 0f)
                    lineTo(stroke / 2, size.height - r)
                    quadraticTo(stroke / 2, size.height - stroke / 2, r, size.height - stroke / 2)
                    lineTo(size.width - r, size.height - stroke / 2)
                    quadraticTo(size.width - stroke / 2, size.height - stroke / 2, size.width - stroke / 2, size.height - r)
                    lineTo(size.width - stroke / 2, 0f)
                }
                drawPath(path, edge, style = androidx.compose.ui.graphics.drawscope.Stroke(width = stroke))
            }
    )
}

/** A story in the list: laid out like an article row, as on the web, with "Story" where the feed name goes. Opens the story. */
@OptIn(ExperimentalFoundationApi::class, ExperimentalLayoutApi::class)
@Composable
fun StoryCard(
    title: String,
    thread: StoryThread,
    score: Double?,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val unread = thread.unreadCount > 0
    Row(
        modifier = modifier
            .fillMaxWidth()
            .combinedClickable(onClick = onClick)
            .semantics { contentDescription = "Story: $title, ${thread.sourceCount} outlets, ${thread.unreadCount} unread" }
            .padding(horizontal = 16.dp, vertical = 14.dp)
    ) {
        RowMarker(unread = unread, selectionMode = false, selected = false)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                StoryKicker()
                DateUtils.formatRelativeTime(thread.lastSeen).takeIf { it.isNotBlank() }?.let {
                    Text(" · updated $it", fontSize = 13.sp, color = TextMuted, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                Spacer(Modifier.weight(1f))
                score?.takeIf { it > 0 }?.let { ScoreBadge(it) }
            }
            Spacer(Modifier.height(4.dp))
            Text(
                text = title,
                fontSize = 15.sp,
                fontWeight = if (unread) FontWeight.SemiBold else FontWeight.Medium,
                color = if (unread) TextPrimary else TextMuted,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                lineHeight = 21.sp
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
                itemVerticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.padding(top = 8.dp)
            ) {
                thread.keyEntities.take(3).forEach { ke ->
                    val color = EntityType.fromKey(ke.entityType)?.color() ?: TextSecondary
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.size(7.dp).background(color, CircleShape))
                        Spacer(Modifier.width(5.dp))
                        Text(ke.label, fontSize = 12.sp, color = TextPrimary, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.widthIn(max = 160.dp))
                    }
                }
                Text(storyStats(thread), fontSize = 12.sp, color = TextMuted)
            }
        }
    }
}

/** One chip under a day divider; [focus] is the list filter it applies (null: nothing to filter by). */
/**
 * One day chip, drawn like the web's DayIntelChips: [kind] is the small uppercase tag in the entity's color, [name]
 * stays in the text color, [extra] (a count or CVSS score) is muted. [signal] is the red "actively exploited" chip,
 * [isNew] the dashed newly-tracked one, [mono] sets the name in the code font (technique and CVE ids).
 */
private data class DayChip(
    val kind: String,
    val name: String,
    val extra: String?,
    val color: Color,
    val focus: com.example.intelfeed.data.model.DayFocus?,
    val signal: Boolean = false,
    val isNew: Boolean = false,
    val mono: String? = null
)

/** The web shows at most this many chips per day. */
private const val MAX_DAY_CHIPS = 5

/** The website's day chips, in its order: exploited count, newly tracked, technique, sector, CVE, actor, malware, product, country (at most five). Each one filters the list to that day's articles that mention it, like the web; tapping it again shows the whole list. */
private fun dayChips(intel: DayIntel, dayKey: String): List<DayChip> = buildList {
    fun times(count: Int) = if (count > 1) "×$count" else null
    fun focus(chip: String, label: String, vararg params: Pair<String, String?>): com.example.intelfeed.data.model.DayFocus? {
        if (params.any { it.second.isNullOrBlank() }) return null
        return com.example.intelfeed.data.model.DayFocus(dayKey, chip, label, params.associate { it.first to it.second!! })
    }
    intel.signals.activelyExploited.takeIf { it > 0 }?.let { n ->
        add(DayChip("", "$n actively exploited", null, CyberRed, focus("signal", "articles mentioning an actively-exploited CVE", "exploited_cves" to "true"), signal = true))
    }
    intel.signals.new?.let { n ->
        val type = EntityType.fromKey(n.type)
        val kind = if (type == EntityType.MALWARE) "new malware" else "new actor"
        // The web draws every new-today chip in the actor color with a dashed border.
        add(DayChip(kind, n.name, if (n.total > 1) "+${n.total - 1}" else null, EntityType.THREAT_ACTOR.color(),
            focus("new", "articles mentioning ${n.name}", "entity_type" to n.type, "entity_id" to n.id), isNew = true))
    }
    intel.ttp?.let { t ->
        add(DayChip("ttp", t.name, times(t.count), EntityType.TTP.color(),
            focus("ttp", "articles mentioning ${t.techniqueId ?: t.name}", "entity_type" to "ttp", "entity_id" to t.id), mono = t.techniqueId))
    }
    intel.sector?.let { add(DayChip("sector", it.name, times(it.count), ThemeEngine.entityColor("sector"), focus("sector", "articles targeting ${it.name}", "sector" to it.slug))) }
    intel.cve?.let { c ->
        add(DayChip(if (c.kev) "cve · kev" else "cve", "", c.cvssScore?.let { String.format(Locale.US, "%.1f", it) } ?: times(c.count),
            EntityType.CVE.color(), focus("cve", "articles mentioning ${c.name}", "entity_type" to "cve", "entity_id" to c.id), mono = c.name))
    }
    listOf(
        Triple("threat_actor", "actor", intel.threatActor),
        Triple("malware", "malware", intel.malware),
        Triple("product", "product", intel.product),
        Triple("country", "country", intel.country)
    ).forEach { (type, kind, e) ->
        e ?: return@forEach
        add(DayChip(kind, e.name, times(e.count), EntityType.fromKey(type)?.color() ?: TextSecondary,
            focus(type, "articles mentioning ${e.name}", "entity_type" to type, "entity_id" to e.id)))
    }
}.filter { it.name.isNotBlank() || !it.mono.isNullOrBlank() }.take(MAX_DAY_CHIPS)

/** Day divider: the day's most-mentioned entities (from the server's day-intel, tap to filter the list) and, as on the web, the saved AI summary's TL;DR inline with "Read the full summary" for the rest. The saved summary loads as the day scrolls into view; reading it doesn't generate anything or use AI tokens. */
@Composable
fun DayHeader(
    label: String,
    dayKey: String,
    dayIntel: DayIntel?,
    // False until the chips were fetched (a fetched day with nothing to show is true with a null dayIntel).
    dayIntelKnown: Boolean,
    onLoadDayIntel: () -> Unit,
    dailySummary: DailySummary?,
    summaryChecked: Boolean,
    summaryLoading: Boolean,
    summaryFailed: Boolean,
    onRequestSummary: () -> Unit,
    serverUrl: String?,
    // "Summarize day" for a day without a saved summary; null hides it (a day with fewer than two articles, as on the web).
    onGenerateSummary: (() -> Unit)? = null,
    summaryGenerating: Boolean = false,
    // Listen: reads the whole summary aloud; [listening] while it is being read.
    onListen: ((String) -> Unit)? = null,
    listening: Boolean = false,
    onOpenLink: (String) -> Unit,
    // The day chip filtering the list, if any, and what tapping a chip does.
    activeFocus: com.example.intelfeed.data.model.DayFocus? = null,
    onDayFocus: (com.example.intelfeed.data.model.DayFocus) -> Unit = {},
    modifier: Modifier = Modifier,
    // Shown when the day has unread articles; the caller confirms before marking.
    onMarkDayRead: (() -> Unit)? = null
) {
    var expanded by rememberSaveable(dayKey) { mutableStateOf(false) }
    // Runs when the divider scrolls into view (off-screen days cost nothing), and again after a refresh or scope change clears the day's data while the divider stays on screen.
    LaunchedEffect(dayKey, dayIntelKnown) { if (!dayIntelKnown) onLoadDayIntel() }
    // The saved summary, the same way (GET only: a day with none shows nothing).
    LaunchedEffect(dayKey, summaryChecked) { if (!summaryChecked && !summaryLoading && !summaryFailed) onRequestSummary() }

    val summary = dailySummary?.summary?.takeIf { it.isNotBlank() }
    val tldr = remember(summary) { summary?.let(::summaryTldr) }
    val hasMore = summary != null && tldr != null && tldr.length < summary.trim().length
    val minutes = remember(summary) { summary?.let { maxOf(1, Math.round(summaryWordCount(it) / 230f)) } ?: 1 }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .background(SlateDark900)
            .drawBehind { drawLine(SlateDark700, androidx.compose.ui.geometry.Offset(0f, size.height), androidx.compose.ui.geometry.Offset(size.width, size.height), 1.dp.toPx()) }
            .padding(start = 16.dp, end = 8.dp, top = 10.dp, bottom = 10.dp)
    ) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(
                DateUtils.dayDividerLabel(label, dayKey).uppercase(Locale.getDefault()),
                fontSize = 12.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 0.8.sp,
                color = TextMuted,
                modifier = Modifier.weight(1f)
            )
            if (onMarkDayRead != null) {
                IconButton(onClick = onMarkDayRead, modifier = Modifier.size(36.dp)) {
                    Icon(Icons.Default.DoneAll, contentDescription = "Mark $label as read", tint = TextMuted, modifier = Modifier.size(18.dp))
                }
            }
            if (summaryFailed) {
                androidx.compose.material3.TextButton(
                    onClick = onRequestSummary,
                    contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 8.dp)
                ) {
                    Text("Retry summary", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = CyberAmber)
                }
            }
        }

        val chips = remember(dayIntel, dayKey, ThemeEngine.variables) { dayIntel?.let { dayChips(it, dayKey) }.orEmpty() }
        if (chips.isNotEmpty()) {
            Spacer(Modifier.height(4.dp))
            Row(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(end = 8.dp)
            ) {
                chips.forEach { chip ->
                    val active = activeFocus != null && chip.focus != null && activeFocus.dayKey == chip.focus.dayKey && activeFocus.chip == chip.focus.chip
                    DayChipView(chip, active, onDayFocus)
                }
            }
        }

        if (summary == null && summaryChecked && !summaryFailed && onGenerateSummary != null) {
            Spacer(Modifier.height(8.dp))
            androidx.compose.material3.OutlinedButton(
                onClick = onGenerateSummary,
                enabled = !summaryGenerating,
                shape = RoundedCornerShape(8.dp),
                border = androidx.compose.foundation.BorderStroke(1.dp, SlateDark700),
                contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 12.dp, vertical = 6.dp)
            ) {
                if (summaryGenerating) {
                    androidx.compose.material3.CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp, color = TextMuted)
                } else {
                    Icon(Icons.Default.AutoAwesome, contentDescription = null, tint = TextSecondary, modifier = Modifier.size(16.dp))
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    when {
                        summaryGenerating -> "Summarizing…"
                        DateUtils.dayDividerLabel(label, dayKey).startsWith("Today", ignoreCase = true) -> "Summarize today"
                        else -> "Summarize day"
                    },
                    fontSize = 13.sp,
                    color = TextPrimary
                )
            }
        }
        if (summary != null && tldr != null) {
            Spacer(Modifier.height(8.dp))
            // Collapsed, the web shows the TL;DR text without its own "## TL;DR" heading.
            val shown = if (expanded) summary else tldr.replace(Regex("^##\\s+[^\\n]*\\n+"), "")
            val blocks = remember(shown, serverUrl) { MarkdownText.parse(shown, serverUrl) }
            Column(Modifier.padding(end = 8.dp)) {
                ArticleContent(blocks = blocks, fontSize = ReaderFontSize.SMALL, onLinkClick = onOpenLink)
                Spacer(Modifier.height(4.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    if (hasMore) {
                        androidx.compose.material3.OutlinedButton(
                            onClick = { expanded = !expanded },
                            shape = RoundedCornerShape(8.dp),
                            border = androidx.compose.foundation.BorderStroke(1.dp, SlateDark700),
                            contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 14.dp, vertical = 6.dp)
                        ) {
                            Text(
                                if (expanded) "Show less" else "Read the full summary · about $minutes min",
                                fontSize = 13.sp,
                                color = TextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    if (onListen != null) {
                        // The web's Listen / Stop: reads the whole summary, not just the TL;DR.
                        androidx.compose.material3.OutlinedButton(
                            onClick = { onListen(summary) },
                            shape = RoundedCornerShape(8.dp),
                            border = androidx.compose.foundation.BorderStroke(1.dp, SlateDark700),
                            contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                        ) {
                            Icon(if (listening) Icons.Default.Stop else Icons.AutoMirrored.Filled.VolumeUp, contentDescription = null, tint = TextSecondary, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(if (listening) "Stop" else "Listen", fontSize = 13.sp, color = TextPrimary)
                        }
                    }
                }
            }
        }
    }
}

/** The summary's TL;DR: everything before its second top-level `## ` heading (the web's tldrOnly), without the rule (`---`) that closes the section, since the button below already separates it. A summary without sections is all TL;DR. */
fun summaryTldr(summary: String): String {
    val lines = summary.split("\n")
    var seenH2 = 0
    for ((i, line) in lines.withIndex()) {
        if (Regex("^##\\s+").containsMatchIn(line)) {
            seenH2++
            if (seenH2 == 2) return lines.take(i).joinToString("\n").trim().replace(TRAILING_RULE, "").trim()
        }
    }
    return summary
}

private val TRAILING_RULE = Regex("(\\n\\s*([-*_])(\\s*\\2){2,}\\s*)+$")

/** Words in a markdown summary, ignoring link targets and markup (the web's wordCount, for "about N min" at 230 words a minute). */
fun summaryWordCount(summary: String): Int =
    summary.replace(Regex("\\]\\([^)]*\\)"), "]")
        .replace(Regex("[#*_>`\\[\\]|]"), " ")
        .split(Regex("\\s+"))
        .count { w -> w.any { it.isLetterOrDigit() || it == '_' } }

@Composable
private fun DayChipView(chip: DayChip, active: Boolean, onDayFocus: (com.example.intelfeed.data.model.DayFocus) -> Unit) {
    val focus = chip.focus
    val shape = RoundedCornerShape(50)
    val c = chip.color
    // The web's tints: 10% fill and a 35% border (40% and a full ring while the chip filters the list); the red signal chip is stronger.
    val fill = c.copy(alpha = when { active -> 0.40f; chip.signal -> 0.20f; else -> 0.10f })
    val border = c.copy(alpha = when { active -> 1f; chip.signal -> 0.65f; else -> 0.35f })
    val dashed = chip.isNew && !active
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp),
        modifier = Modifier
            .heightIn(min = 30.dp)
            .clip(shape)
            .background(fill, shape)
            .then(
                if (dashed) Modifier.drawBehind {
                    val stroke = 1.dp.toPx()
                    drawRoundRect(
                        color = border,
                        topLeft = androidx.compose.ui.geometry.Offset(stroke / 2, stroke / 2),
                        size = androidx.compose.ui.geometry.Size(size.width - stroke, size.height - stroke),
                        cornerRadius = androidx.compose.ui.geometry.CornerRadius(size.height / 2),
                        style = androidx.compose.ui.graphics.drawscope.Stroke(
                            width = stroke,
                            pathEffect = androidx.compose.ui.graphics.PathEffect.dashPathEffect(floatArrayOf(4.dp.toPx(), 3.dp.toPx()))
                        )
                    )
                } else Modifier.border(if (active) 2.dp else 1.dp, border, shape)
            )
            .then(
                if (focus != null) Modifier.clickable(
                    onClickLabel = if (active) "Show all articles again" else "Show only ${focus.label}",
                    onClick = { onDayFocus(focus) }
                ) else Modifier
            )
            .padding(start = if (chip.signal) 10.dp else 6.dp, end = 10.dp, top = 3.dp, bottom = 3.dp)
    ) {
        if (chip.signal) {
            Box(Modifier.size(7.dp).background(c, CircleShape))
        }
        if (chip.isNew) Icon(Icons.Default.Star, contentDescription = null, tint = CyberAmber, modifier = Modifier.size(13.dp))
        if (chip.kind.isNotEmpty()) {
            Text(
                chip.kind.uppercase(Locale.getDefault()),
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 0.5.sp,
                color = c,
                maxLines = 1,
                modifier = Modifier.background(c.copy(alpha = 0.18f), RoundedCornerShape(50)).padding(horizontal = 5.dp, vertical = 1.dp)
            )
        }
        chip.mono?.let {
            Text(it, fontSize = 12.sp, fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace, color = TextPrimary, maxLines = 1)
        }
        if (chip.name.isNotEmpty()) {
            Text(
                chip.name,
                fontSize = 12.sp,
                fontWeight = if (chip.signal || active) FontWeight.SemiBold else FontWeight.Medium,
                // The signal chip's text leans red, as on the web; every other name stays in the text color.
                color = if (chip.signal) androidx.compose.ui.graphics.lerp(TextPrimary, c, 0.75f) else TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.widthIn(max = 200.dp)
            )
        }
        chip.extra?.let { Text(it, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = TextMuted, maxLines = 1) }
        if (active) Icon(Icons.Default.Close, contentDescription = null, tint = TextPrimary, modifier = Modifier.size(12.dp))
    }
}

/** Tag colors come from the server as hex strings (#8B5CF6). Colors too dark for dark themes (or too light for light themes) fall back to secondary text. */
fun tagColor(hex: String?): Color {
    val parsed = hex?.removePrefix("#")?.takeIf { it.length == 6 }?.toLongOrNull(16) ?: return CyberBlue
    val color = Color(0xFF000000 or parsed)
    val luminance = 0.299f * color.red + 0.587f * color.green + 0.114f * color.blue
    return if (!ThemeEngine.isLightTheme && luminance < 0.25f) TextSecondary
    else if (ThemeEngine.isLightTheme && luminance > 0.85f) TextSecondary
    else color
}

