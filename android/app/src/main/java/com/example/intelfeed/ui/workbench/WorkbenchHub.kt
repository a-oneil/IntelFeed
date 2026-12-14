package com.example.intelfeed.ui.workbench

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.automirrored.filled.ListAlt
import androidx.compose.material.icons.automirrored.filled.StickyNote2
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Business
import androidx.compose.material.icons.filled.Campaign
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.FactCheck
import androidx.compose.material.icons.filled.GppMaybe
import androidx.compose.material.icons.filled.GpsFixed
import androidx.compose.material.icons.filled.GridView
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Inventory2
import androidx.compose.material.icons.filled.Layers
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MonitorHeart
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Tag
import androidx.compose.material.icons.filled.TrackChanges
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.intelfeed.data.model.EntityType
import com.example.intelfeed.theme.CyberBlue
import com.example.intelfeed.theme.SlateDark600
import com.example.intelfeed.theme.SlateDark700
import com.example.intelfeed.theme.SlateDark800
import com.example.intelfeed.theme.SlateDark900
import com.example.intelfeed.theme.TextMuted
import com.example.intelfeed.theme.TextPrimary
import com.example.intelfeed.theme.ThemeEngine
import com.example.intelfeed.ui.WorkbenchTab
import com.example.intelfeed.ui.components.color
import com.example.intelfeed.ui.i18n.LocalStrings
import com.example.intelfeed.ui.i18n.tr

/** A tile on the hub: a Workbench section, or (with a null [tab]) the Requirements page. */
private data class HubTile(val label: String, val icon: ImageVector, val color: Color, val tab: WorkbenchTab?)

private data class HubGroup(val title: String, val tiles: List<HubTile>)

/** The hub's groups, in the web Workbench sidebar's order: Detection (Threats last), Entities (A–Z), Intelligence, then Review for admins. */
@Composable
private fun hubGroups(isAdmin: Boolean): List<HubGroup> {
    val detect = ThemeEngine.domainAccentColor("detect")
    val intel = ThemeEngine.domainAccentColor("intel")
    fun entity(label: String, icon: ImageVector, type: EntityType, tab: WorkbenchTab) = HubTile(label, icon, type.color(), tab)
    return listOfNotNull(
        HubGroup(tr("DETECTION"), listOf(
            HubTile(tr("ATT&CK matrix"), Icons.Default.GridView, detect, WorkbenchTab.ATTACK_MATRIX),
            HubTile(tr("Rules library"), Icons.Default.Code, detect, WorkbenchTab.RULES),
            HubTile(tr("Telemetry"), Icons.Default.MonitorHeart, detect, WorkbenchTab.TELEMETRY_NOTES),
            HubTile(tr("Threats"), Icons.Default.Warning, detect, WorkbenchTab.THREATS)
        )),
        HubGroup(tr("ENTITIES"), listOf(
            entity(tr("Campaigns"), Icons.Default.Campaign, EntityType.CAMPAIGN, WorkbenchTab.CAMPAIGNS),
            entity(tr("Countries"), Icons.Default.Public, EntityType.COUNTRY, WorkbenchTab.COUNTRIES),
            entity(tr("CVEs"), Icons.Default.GppMaybe, EntityType.CVE, WorkbenchTab.CVES),
            entity(tr("Malware"), Icons.Default.BugReport, EntityType.MALWARE, WorkbenchTab.MALWARE),
            entity(tr("Mitigations"), Icons.Default.VerifiedUser, EntityType.MITIGATION, WorkbenchTab.MITIGATIONS),
            entity(tr("Observables"), Icons.Default.Tag, EntityType.OBSERVABLE, WorkbenchTab.OBSERVABLES),
            entity(tr("Products"), Icons.Default.Inventory2, EntityType.PRODUCT, WorkbenchTab.PRODUCTS),
            entity(LocalStrings.current.tabThreatActors, Icons.Default.Person, EntityType.THREAT_ACTOR, WorkbenchTab.ACTORS),
            entity(tr("Tools"), Icons.Default.Build, EntityType.TOOL, WorkbenchTab.TOOLS),
            entity(tr("TTPs"), Icons.Default.TrackChanges, EntityType.TTP, WorkbenchTab.TTPS),
            entity(tr("Vendors"), Icons.Default.Business, EntityType.VENDOR, WorkbenchTab.VENDORS),
            entity(tr("Weaknesses"), Icons.Default.Layers, EntityType.WEAKNESS, WorkbenchTab.WEAKNESSES)
        )),
        HubGroup(tr("INTELLIGENCE"), listOf(
            HubTile(tr("Ransomware"), Icons.Default.Lock, intel, WorkbenchTab.RANSOMWARE),
            HubTile(tr("Requirements"), Icons.Default.GpsFixed, intel, null),
            HubTile(tr("Watchlist"), Icons.Default.Visibility, intel, WorkbenchTab.WATCHLIST)
        )),
        if (isAdmin) HubGroup(tr("REVIEW · ADMIN"), listOf(
            HubTile(tr("Queue"), Icons.AutoMirrored.Filled.ListAlt, CyberBlue, WorkbenchTab.REVIEW_QUEUE),
            HubTile(tr("Entities"), Icons.Default.FactCheck, CyberBlue, WorkbenchTab.REVIEW_ENTITIES),
            HubTile(tr("Relationships"), Icons.Default.Link, CyberBlue, WorkbenchTab.REVIEW_RELATIONSHIPS),
            HubTile(tr("History"), Icons.Default.History, CyberBlue, WorkbenchTab.REVIEW_HISTORY)
        )) else null
    )
}

/**
 * The Workbench's front page, laid out like the desktop Workbench sidebar: Threats and Reports first, then the
 * Detection, Entities, Intelligence and (for admins) Review sections as tiles. The field filters the tiles and
 * can search everything for what was typed.
 */
@Composable
fun WorkbenchHub(
    isAdmin: Boolean,
    onOpen: (WorkbenchTab) -> Unit,
    onRequirements: () -> Unit,
    onSearchEverything: (String) -> Unit
) {
    var query by rememberSaveable { mutableStateOf("") }
    val q = query.trim()
    val groups = hubGroups(isAdmin)
    val shown = if (q.isEmpty()) groups else groups.map { g -> g.copy(tiles = g.tiles.filter { it.label.contains(q, ignoreCase = true) }) }.filter { it.tiles.isNotEmpty() }
    val open: (HubTile) -> Unit = { tile -> tile.tab?.let(onOpen) ?: onRequirements() }
    // Notes and Reports sit above the groups, as on the web Workbench sidebar.
    val primary = listOf(
        HubTile(tr("Notes"), Icons.AutoMirrored.Filled.StickyNote2, ThemeEngine.domainAccentColor("intel"), WorkbenchTab.NOTES),
        HubTile(tr("Reports"), Icons.Default.Description, ThemeEngine.domainAccentColor("intel"), WorkbenchTab.REPORTS)
    ).filter { q.isEmpty() || it.label.contains(q, ignoreCase = true) }

    LazyColumn(
        modifier = Modifier.fillMaxSize().background(SlateDark900).imePadding(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item(key = "title") {
            Text(
                LocalStrings.current.navWorkbench,
                fontSize = 24.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = (-0.3).sp,
                color = TextPrimary,
                modifier = Modifier.padding(top = 18.dp)
            )
        }
        item(key = "search") { HubSearchField(query, onChange = { query = it }, onSubmit = { if (q.isNotEmpty()) onSearchEverything(q) }) }
        if (q.isNotEmpty()) {
            item(key = "search-everything") {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).clip(RoundedCornerShape(14.dp))
                        .background(SlateDark800).clickable { onSearchEverything(q) }.padding(horizontal = 14.dp)
                ) {
                    Icon(Icons.Default.Search, contentDescription = null, tint = CyberBlue, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(12.dp))
                    Text(tr("Search everything for “{0}”", q), fontSize = 15.sp, color = TextPrimary, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Icon(Icons.AutoMirrored.Filled.ArrowForward, contentDescription = null, tint = TextMuted, modifier = Modifier.size(18.dp))
                }
            }
        }
        if (primary.isNotEmpty()) {
            item(key = "primary") {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    primary.forEach { tile -> PrimaryTile(tile, Modifier.weight(1f)) { open(tile) } }
                    if (primary.size == 1) Spacer(Modifier.weight(1f))
                }
            }
        }
        shown.forEach { group ->
            item(key = "g:" + group.title) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(group.title, fontSize = 12.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.8.sp, color = TextMuted)
                    group.tiles.chunked(3).forEach { row ->
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            row.forEach { tile -> SectionTile(tile, Modifier.weight(1f)) { open(tile) } }
                            repeat(3 - row.size) { Spacer(Modifier.weight(1f)) }
                        }
                    }
                }
            }
        }
        if (q.isNotEmpty() && shown.isEmpty() && primary.isEmpty()) {
            item(key = "none") { Text(tr("No matching tabs"), color = TextMuted, fontSize = 14.sp) }
        }
    }
}

@Composable
private fun HubSearchField(value: String, onChange: (String) -> Unit, onSubmit: () -> Unit) {
    val focus = LocalFocusManager.current
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .height(46.dp)
            .clip(RoundedCornerShape(23.dp))
            .background(SlateDark800)
            .border(1.dp, SlateDark600, RoundedCornerShape(23.dp))
            .padding(start = 16.dp, end = 4.dp)
    ) {
        Icon(Icons.Default.Search, contentDescription = null, tint = TextMuted, modifier = Modifier.size(20.dp))
        Spacer(Modifier.width(10.dp))
        Box(Modifier.weight(1f)) {
            if (value.isEmpty()) Text(tr("Find a section or entity"), color = TextMuted, fontSize = 15.sp, maxLines = 1)
            BasicTextField(
                value = value,
                onValueChange = onChange,
                singleLine = true,
                textStyle = TextStyle(color = TextPrimary, fontSize = 15.sp),
                cursorBrush = SolidColor(CyberBlue),
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                keyboardActions = KeyboardActions(onSearch = { focus.clearFocus(); onSubmit() }),
                modifier = Modifier.fillMaxWidth()
            )
        }
        if (value.isNotEmpty()) {
            IconButton(onClick = { onChange("") }) { Icon(Icons.Default.Close, contentDescription = tr("Clear search"), tint = TextMuted) }
        }
    }
}

@Composable
private fun TileIcon(icon: ImageVector, color: Color, size: Int) {
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier.size(size.dp).clip(RoundedCornerShape((size / 3.5f).dp)).background(color.copy(alpha = 0.15f))
    ) {
        Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size((size * 0.6f).dp))
    }
}

@Composable
private fun PrimaryTile(tile: HubTile, modifier: Modifier, onClick: () -> Unit) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = modifier
            .height(60.dp)
            .clip(RoundedCornerShape(14.dp))
            .background(SlateDark800)
            .border(1.dp, SlateDark700, RoundedCornerShape(14.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp)
    ) {
        TileIcon(tile.icon, tile.color, 32)
        Spacer(Modifier.width(12.dp))
        Text(tile.label, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = TextPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
private fun SectionTile(tile: HubTile, modifier: Modifier, onClick: () -> Unit) {
    Column(
        verticalArrangement = Arrangement.SpaceBetween,
        modifier = modifier
            .height(64.dp)
            .clip(RoundedCornerShape(14.dp))
            .background(SlateDark800)
            .border(1.dp, SlateDark700, RoundedCornerShape(14.dp))
            .clickable(onClick = onClick)
            .padding(10.dp)
    ) {
        TileIcon(tile.icon, tile.color, 24)
        Text(tile.label, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = TextPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}
