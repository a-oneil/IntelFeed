package com.example.intelfeed.ui.reader

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowLeft
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.filled.VolumeUp
import androidx.compose.material.icons.filled.Bookmark
import androidx.compose.material.icons.filled.BookmarkBorder
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.GpsFixed
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.StarBorder
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.ThumbDown
import androidx.compose.material.icons.filled.ThumbUp
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.intelfeed.data.model.Cve
import com.example.intelfeed.data.model.EntityType
import com.example.intelfeed.data.model.EntryIntel
import com.example.intelfeed.data.model.PirMatch
import com.example.intelfeed.data.model.Signal
import com.example.intelfeed.data.model.SimilarEntry
import com.example.intelfeed.theme.CyberAmber
import com.example.intelfeed.theme.CyberBlue
import com.example.intelfeed.theme.CyberGreen
import com.example.intelfeed.theme.CyberRed
import com.example.intelfeed.theme.SlateDark600
import com.example.intelfeed.theme.SlateDark700
import com.example.intelfeed.theme.SlateDark800
import com.example.intelfeed.theme.SlateDark900
import com.example.intelfeed.theme.TextMuted
import com.example.intelfeed.theme.TextPrimary
import com.example.intelfeed.theme.TextSecondary
import com.example.intelfeed.theme.ThemeEngine
import com.example.intelfeed.ui.components.ScoreBadge
import com.example.intelfeed.ui.components.color
import com.example.intelfeed.ui.components.familyOf
import com.example.intelfeed.ui.components.scoreColor
import com.example.intelfeed.ui.components.signalFamilyColor
import com.example.intelfeed.ui.components.signalLabel
import com.example.intelfeed.ui.entity.EntityRef
import com.example.intelfeed.ui.entity.cvssTone
import com.example.intelfeed.util.Clipboard
import com.example.intelfeed.util.DateUtils
import java.util.Locale

/** One entity found in the article, as a chip. */
data class IntelChip(val label: String, val ref: EntityRef, val color: Color)

/** The article's entities of one type. */
data class IntelGroup(val title: String, val type: EntityType, val chips: List<IntelChip>)

/** The article's entities grouped by type, in reading order: actors and malware first, then vulnerabilities (known-exploited, then by CVSS), techniques, tools, vendors, products, countries, weaknesses, mitigations and observables. */
fun intelGroups(intel: EntryIntel): List<IntelGroup> {
    fun chip(type: EntityType, label: String, id: String, name: String, color: Color = type.color()) = IntelChip(label, EntityRef(type, id, name), color)
    val cves = intel.cves.sortedWith(compareByDescending<Cve> { it.isKev }.thenByDescending { it.cvssScore?.toDoubleOrNull() ?: 0.0 })
    return listOf(
        IntelGroup("Threat actors", EntityType.THREAT_ACTOR, intel.threatActors.map { chip(EntityType.THREAT_ACTOR, it.name, it.id, it.name) }),
        IntelGroup("Malware", EntityType.MALWARE, intel.malware.map { chip(EntityType.MALWARE, it.name, it.id, it.name) }),
        IntelGroup("Vulnerabilities", EntityType.CVE, cves.map { c ->
            val color = if (c.isKev) CyberRed else cvssTone(c.cvssScore?.toDoubleOrNull()).color()
            chip(EntityType.CVE, if (c.isKev) "${c.cveId} · KEV" else c.cveId, c.cveId, c.cveId, color)
        }),
        IntelGroup("Techniques", EntityType.TTP, intel.ttps.map { t -> chip(EntityType.TTP, "${t.techniqueId} ${t.techniqueName.orEmpty()}".trim(), t.techniqueId, t.techniqueId) }),
        IntelGroup("Tools", EntityType.TOOL, intel.tools.map { chip(EntityType.TOOL, it.name, it.id, it.name) }),
        IntelGroup("Vendors", EntityType.VENDOR, intel.vendors.map { chip(EntityType.VENDOR, it.name, it.id, it.name) }),
        IntelGroup("Products", EntityType.PRODUCT, intel.products.map { chip(EntityType.PRODUCT, it.name, it.id, it.name) }),
        IntelGroup("Countries", EntityType.COUNTRY, intel.countries.map { c ->
            chip(EntityType.COUNTRY, if (c.role != null && c.role != "mentioned") "${c.name} · ${c.role}" else c.name, c.id, c.name)
        }),
        IntelGroup("Weaknesses", EntityType.WEAKNESS, intel.cwes.map { chip(EntityType.WEAKNESS, it.cweId, it.cweId, it.displayTitle) }),
        IntelGroup("Mitigations", EntityType.MITIGATION, intel.mitigations.map { m -> chip(EntityType.MITIGATION, listOfNotNull(m.mitreId, m.name).joinToString(" "), m.id, m.name) }),
        IntelGroup("Observables", EntityType.OBSERVABLE, intel.observables.map { chip(EntityType.OBSERVABLE, it.value, it.id, it.value) })
    ).filter { it.chips.isNotEmpty() }
}

private val MONOSPACE_TYPES = setOf(EntityType.CVE, EntityType.TTP, EntityType.WEAKNESS, EntityType.OBSERVABLE)

/** The tabs of the "In this article" sheet. */
enum class ArticleSheetTab { ENTITIES, REQUIREMENTS, WHY }

/** An entity chip: tinted outline in its type's color. */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun IntelChipView(chip: IntelChip, onClick: () -> Unit, onLongClick: (() -> Unit)? = null, monospace: Boolean = false) {
    val shape = RoundedCornerShape(17.dp)
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
            .heightIn(min = 34.dp)
            .clip(shape)
            .background(chip.color.copy(alpha = 0.10f))
            .border(1.dp, chip.color.copy(alpha = 0.35f), shape)
            .combinedClickable(onClick = onClick, onLongClick = onLongClick)
            .padding(horizontal = 12.dp)
    ) {
        Text(
            chip.label,
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold,
            color = chip.color,
            fontFamily = if (monospace) FontFamily.Monospace else null,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/**
 * The strip under an article's title: the requirements it matches, its first three entities, then "+N" for the
 * rest or "More" when the sheet has similar coverage or ranking signals to show. Requirements, "+N" and "More"
 * open the "In this article" sheet; an entity opens its profile.
 */
@Composable
fun ArticleIntelStrip(
    intel: EntryIntel?,
    requirementCount: Int,
    // Similar coverage or ranking signals: the sheet is worth opening even with no hidden entities.
    hasMore: Boolean,
    onOpenSheet: (ArticleSheetTab) -> Unit,
    onOpenEntity: (EntityRef) -> Unit,
    modifier: Modifier = Modifier
) {
    val chips = intel?.let { intelGroups(it).flatMap { g -> g.chips } }.orEmpty()
    if (chips.isEmpty() && requirementCount == 0 && !hasMore) return
    val shown = chips.take(3)
    Row(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        modifier = modifier.fillMaxWidth().horizontalScroll(rememberScrollState())
    ) {
        if (requirementCount > 0) {
            val pir = ThemeEngine.entityColor("pir")
            val shape = RoundedCornerShape(17.dp)
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .heightIn(min = 34.dp)
                    .clip(shape)
                    .background(pir.copy(alpha = 0.10f))
                    .border(1.dp, pir.copy(alpha = 0.35f), shape)
                    .clickable { onOpenSheet(ArticleSheetTab.REQUIREMENTS) }
                    .padding(horizontal = 12.dp)
            ) {
                Icon(Icons.Default.GpsFixed, contentDescription = null, tint = pir, modifier = Modifier.size(14.dp))
                Spacer(Modifier.width(6.dp))
                Text(if (requirementCount == 1) "1 requirement" else "$requirementCount requirements", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = pir)
            }
        }
        shown.forEach { chip -> IntelChipView(chip, onClick = { onOpenEntity(chip.ref) }) }
        val hidden = chips.size - shown.size
        if (hidden > 0 || hasMore) {
            MoreChip(if (hidden > 0) "+$hidden" else "More") { onOpenSheet(ArticleSheetTab.ENTITIES) }
        }
    }
}

@Composable
private fun MoreChip(label: String, onClick: () -> Unit) {
    val shape = RoundedCornerShape(17.dp)
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
            .heightIn(min = 34.dp)
            .clip(shape)
            .border(1.dp, SlateDark600, shape)
            .clickable(onClickLabel = "Everything in this article", onClick = onClick)
            .padding(horizontal = 12.dp)
    ) {
        Text(label, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = TextSecondary)
    }
}

/** The "In this article" sheet: the article's entities and similar coverage, the requirements it matches, and why it is ranked. */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun InThisArticleSheet(
    tab: ArticleSheetTab,
    onTab: (ArticleSheetTab) -> Unit,
    intel: EntryIntel?,
    similar: List<SimilarEntry>,
    pirMatches: List<PirMatch>,
    score: Double?,
    signals: List<Signal>,
    vote: Int,
    onVote: (Int) -> Unit,
    onOpenEntity: (EntityRef) -> Unit,
    onOpenEntry: (String) -> Unit,
    onOpenThread: (String, String?) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = SlateDark800,
        shape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp)
    ) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).navigationBarsPadding().padding(start = 20.dp, end = 20.dp, bottom = 24.dp)) {
            Text("In this article", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = TextPrimary)
            Spacer(Modifier.height(16.dp))
            Row(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(20.dp)).background(SlateDark900).border(1.dp, SlateDark600, RoundedCornerShape(20.dp)).padding(2.dp),
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                val tabs = listOf(
                    ArticleSheetTab.ENTITIES to "Entities · ${intel?.count ?: 0}",
                    ArticleSheetTab.REQUIREMENTS to "Requirements · ${pirMatches.size}",
                    ArticleSheetTab.WHY to (score?.let { "Why " + String.format(Locale.US, "%.1f", it) } ?: "Why")
                )
                tabs.forEach { (t, label) ->
                    val selected = t == tab
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier
                            .weight(1f)
                            .height(36.dp)
                            .clip(RoundedCornerShape(18.dp))
                            .background(if (selected) SlateDark600 else Color.Transparent)
                            .clickable { onTab(t) }
                    ) {
                        Text(label, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = if (selected) TextPrimary else TextMuted, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
            }
            Spacer(Modifier.height(4.dp))
            when (tab) {
                ArticleSheetTab.ENTITIES -> {
                    val groups = intel?.let { intelGroups(it) }.orEmpty()
                    if (intel == null) SheetNote("Loading linked intelligence…")
                    else if (groups.isEmpty()) SheetNote("No entities were found in this article.")
                    groups.forEach { group ->
                        SheetSection(group.title.uppercase(Locale.getDefault()))
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            group.chips.forEach { chip ->
                                IntelChipView(
                                    chip,
                                    monospace = group.type in MONOSPACE_TYPES,
                                    onClick = { onDismiss(); onOpenEntity(chip.ref) },
                                    onLongClick = { Clipboard.copy(context, group.type.label, chip.ref.name.ifBlank { chip.ref.id }) }
                                )
                            }
                        }
                    }
                    if (similar.isNotEmpty()) {
                        SheetSection("SIMILAR COVERAGE")
                        similar.forEach { item ->
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).clickable { onDismiss(); onOpenEntry(item.id) }.padding(vertical = 6.dp)
                            ) {
                                Text(
                                    item.similarity?.let { "${(it * 100).toInt()}%" } ?: "",
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = ThemeEngine.domainAccentColor("ai"),
                                    modifier = Modifier.width(44.dp)
                                )
                                Column(Modifier.weight(1f)) {
                                    Text(item.title, fontSize = 14.sp, color = TextPrimary, maxLines = 2, overflow = TextOverflow.Ellipsis)
                                    Text(
                                        listOfNotNull(item.feedTitle, DateUtils.formatRelativeTime(item.publishedAt).takeIf { it.isNotBlank() }).joinToString(" · "),
                                        fontSize = 12.sp, color = TextMuted, maxLines = 1, overflow = TextOverflow.Ellipsis
                                    )
                                }
                                val slug = item.threadSlug
                                if (slug != null) {
                                    Text(
                                        "Story",
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = ThemeEngine.domainAccentColor("ai"),
                                        modifier = Modifier.clip(RoundedCornerShape(6.dp)).clickable { onDismiss(); onOpenThread(slug, item.threadTitle) }.padding(8.dp)
                                    )
                                }
                            }
                        }
                    }
                }
                ArticleSheetTab.REQUIREMENTS -> {
                    if (pirMatches.isEmpty()) SheetNote("This article doesn't match any of your intelligence requirements.")
                    pirMatches.forEach { m ->
                        Row(verticalAlignment = Alignment.Top, modifier = Modifier.fillMaxWidth().padding(top = 14.dp)) {
                            val color = when (m.priority?.lowercase()) {
                                "critical" -> CyberRed
                                "high" -> CyberAmber
                                else -> CyberBlue
                            }
                            Surface(color = color.copy(alpha = 0.16f), shape = RoundedCornerShape(6.dp)) {
                                Text(
                                    m.priority?.replaceFirstChar { it.titlecase(Locale.US) } ?: "PIR",
                                    fontSize = 11.sp, fontWeight = FontWeight.Bold, color = color,
                                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp)
                                )
                            }
                            Spacer(Modifier.width(10.dp))
                            Column(Modifier.weight(1f)) {
                                Text(m.title, fontSize = 14.sp, color = TextPrimary, fontWeight = FontWeight.Medium)
                                val why = listOfNotNull(
                                    m.matchType?.let { type -> m.matchedOn?.let { "$type: $it" } },
                                    m.relevance?.let { "$it relevance" }
                                ).joinToString(" · ")
                                if (why.isNotEmpty()) Text(why, fontSize = 12.sp, color = TextMuted)
                            }
                        }
                    }
                }
                ArticleSheetTab.WHY -> WhyRanked(score, signals, vote, onVote)
            }
        }
    }
}

@Composable
private fun SheetSection(text: String) {
    Text(text, fontSize = 12.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.8.sp, color = TextMuted, modifier = Modifier.padding(top = 18.dp, bottom = 8.dp))
}

@Composable
private fun SheetNote(text: String) {
    Text(text, fontSize = 14.sp, color = TextMuted, modifier = Modifier.padding(top = 16.dp))
}

/** Why the article is ranked: its score, every signal behind it, and the useful/noise vote. */
@Composable
private fun WhyRanked(score: Double?, signals: List<Signal>, vote: Int, onVote: (Int) -> Unit) {
    Column(Modifier.padding(top = 16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Priority score", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = TextPrimary, modifier = Modifier.weight(1f))
            score?.let { ScoreBadge(it) }
        }
        if (signals.isEmpty()) SheetNote("No individual signals were recorded for this article.")
        val maxWeight = signals.mapNotNull { it.weighted }.maxOrNull()?.takeIf { it > 0 }
        signals.forEach { signal ->
            val family = signal.family ?: familyOf(signal.type)
            val color = signalFamilyColor(family)
            Column(Modifier.padding(top = 14.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(signalLabel(signal.type), fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = color)
                    family?.let {
                        Spacer(Modifier.width(6.dp))
                        Text(it.replaceFirstChar { c -> c.titlecase(Locale.US) }, fontSize = 11.sp, color = TextMuted)
                    }
                    Spacer(Modifier.weight(1f))
                    signal.weighted?.let { Text("+" + String.format(Locale.US, "%.2f", it), fontSize = 11.sp, color = TextMuted) }
                }
                if (signal.explanation.isNotBlank()) {
                    Spacer(Modifier.height(4.dp))
                    Text(signal.explanation, fontSize = 13.sp, color = TextSecondary, lineHeight = 18.sp)
                }
                if (maxWeight != null && signal.weighted != null) {
                    Spacer(Modifier.height(6.dp))
                    Box(Modifier.fillMaxWidth().height(3.dp).clip(RoundedCornerShape(2.dp)).background(SlateDark600)) {
                        Box(Modifier.fillMaxWidth((signal.weighted / maxWeight).toFloat().coerceIn(0.05f, 1f)).height(3.dp).background(color))
                    }
                }
            }
        }
        HorizontalDivider(color = SlateDark700, modifier = Modifier.padding(vertical = 12.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Worth your attention?", fontSize = 14.sp, color = TextSecondary, modifier = Modifier.weight(1f))
            IconButton(onClick = { onVote(1) }) {
                Icon(Icons.Default.ThumbUp, contentDescription = "Useful", tint = if (vote == 1) CyberGreen else TextMuted, modifier = Modifier.size(20.dp))
            }
            IconButton(onClick = { onVote(-1) }) {
                Icon(Icons.Default.ThumbDown, contentDescription = "Noise", tint = if (vote == -1) CyberRed else TextMuted, modifier = Modifier.size(20.dp))
            }
        }
    }
}

/** The score pill beside an article's byline; opens the sheet's Why tab. */
@Composable
fun WhyPill(score: Double, onClick: () -> Unit) {
    val color = scoreColor(score)
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
            .heightIn(min = 28.dp)
            .clip(RoundedCornerShape(14.dp))
            .background(color.copy(alpha = 0.16f))
            .clickable(onClickLabel = "Why this is ranked", onClick = onClick)
            .padding(horizontal = 10.dp)
    ) {
        Text(String.format(Locale.US, "%.1f", score) + " · Why?", fontSize = 12.sp, fontWeight = FontWeight.Bold, color = color)
    }
}

/** The reader's floating bar, in thumb reach: previous, star, bookmark, read aloud, add a note, position, next. */
@Composable
fun ReaderActionBar(
    position: Int,
    count: Int,
    starred: Boolean,
    bookmarked: Boolean,
    speaking: Boolean,
    enabled: Boolean,
    onPrevious: () -> Unit,
    onNext: () -> Unit,
    onStar: () -> Unit,
    onBookmark: () -> Unit,
    onSpeak: () -> Unit,
    onNote: () -> Unit,
    modifier: Modifier = Modifier
) {
    val shape = RoundedCornerShape(28.dp)
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
        modifier = modifier
            .navigationBarsPadding()
            .padding(horizontal = 12.dp, vertical = 16.dp)
            .fillMaxWidth()
            .height(60.dp)
            .shadow(12.dp, shape)
            .clip(shape)
            .background(SlateDark800)
            .border(1.dp, SlateDark600, shape)
            .padding(horizontal = 6.dp)
    ) {
        IconButton(onClick = onPrevious, enabled = position > 0) {
            Icon(Icons.AutoMirrored.Filled.KeyboardArrowLeft, contentDescription = "Previous article", tint = if (position > 0) TextSecondary else SlateDark600)
        }
        IconButton(onClick = onStar, enabled = enabled) {
            Icon(if (starred) Icons.Default.Star else Icons.Default.StarBorder, contentDescription = if (starred) "Unstar" else "Star", tint = if (starred) CyberAmber else TextSecondary)
        }
        IconButton(onClick = onBookmark, enabled = enabled) {
            Icon(if (bookmarked) Icons.Default.Bookmark else Icons.Default.BookmarkBorder, contentDescription = if (bookmarked) "Remove bookmark" else "Bookmark", tint = if (bookmarked) CyberBlue else TextSecondary)
        }
        IconButton(onClick = onSpeak, enabled = enabled) {
            Icon(if (speaking) Icons.Default.Stop else Icons.AutoMirrored.Filled.VolumeUp, contentDescription = if (speaking) "Stop reading aloud" else "Read aloud", tint = if (speaking) CyberGreen else TextSecondary)
        }
        IconButton(onClick = onNote, enabled = enabled) {
            Icon(Icons.Default.Edit, contentDescription = "Add note", tint = TextSecondary)
        }
        Text(
            if (count > 1) "${position + 1}/$count" else "",
            fontSize = 12.sp,
            color = TextMuted,
            textAlign = TextAlign.Center,
            modifier = Modifier.width(40.dp)
        )
        IconButton(onClick = onNext, enabled = position < count - 1) {
            Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = "Next article", tint = if (position < count - 1) TextSecondary else SlateDark600)
        }
    }
}
