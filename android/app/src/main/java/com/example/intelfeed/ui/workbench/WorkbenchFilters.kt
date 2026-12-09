package com.example.intelfeed.ui.workbench

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.sp
import com.example.intelfeed.theme.CyberBlue
import com.example.intelfeed.theme.SlateDark600
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.intelfeed.theme.SlateDark800
import com.example.intelfeed.theme.TextMuted
import com.example.intelfeed.theme.TextPrimary
import com.example.intelfeed.theme.TextSecondary
import com.example.intelfeed.ui.ErrorText
import com.example.intelfeed.ui.WorkbenchTab
import com.example.intelfeed.ui.i18n.LocalStrings
import com.example.intelfeed.ui.i18n.tr
import java.util.Locale

/** Sections whose filter chips take their choices from the server. */
private val SERVER_CHOICE_TABS = setOf(WorkbenchTab.REPORTS, WorkbenchTab.TELEMETRY_NOTES)

/** The threat board's states, shown as a segmented control. Sent as the client-side "state" filter. */
internal val THREAT_STATES = listOf("open" to "Open", "tracked" to "Tracked", "handled" to "Handled")

/**
 * A Workbench section's search and filters: a search field, then one chip per filter. A sort or choice filter
 * opens its options in place; free-text filters live in the "More filters" sheet. The threat board gets its
 * Open / Tracked / Handled switch and time window instead.
 */
@Composable
internal fun WorkbenchQueryBar(
    tab: WorkbenchTab, query: WorkbenchQuery, onSearch: (String) -> Unit,
    onFilters: (Map<String, String>) -> Unit,
    loadFields: suspend (WorkbenchTab) -> Result<List<WorkbenchFilter>>
) {
    val filters = query.filters
    var available by remember(tab) { mutableStateOf(tab.filterFields()) }
    val fields = remember(available, filters) {
        // An instance can disable an enrichment source while its filter is still applied.
        available + filters.keys.filter { key -> key != "state" && available.none { it.key == key } }
            .map { WorkbenchFilter(it, it.substringAfterLast(':')) }
    }
    var editing by rememberSaveable(tab) { mutableStateOf(false) }
    var loaded by remember(tab) { mutableStateOf(false) }
    var error by remember(tab) { mutableStateOf<String?>(null) }
    var retry by remember(tab) { mutableIntStateOf(0) }
    // Choices some filters take from the server (report templates, note sources, enrichment columns). Loaded once per
    // section, when the filter sheet opens or a filter is set; Reports and Telemetry need them for their chips at once.
    LaunchedEffect(tab, editing, filters.isNotEmpty(), retry) {
        if (!loaded && (editing || filters.isNotEmpty() || tab in SERVER_CHOICE_TABS)) {
            error = null
            loadFields(tab).fold({ available = it; loaded = true }, { error = ErrorText.describe(it) })
        }
    }
    if (!tab.searchable && fields.isEmpty()) return

    Column(Modifier.fillMaxWidth().padding(top = 4.dp, bottom = 10.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        if (tab == WorkbenchTab.THREATS) {
            Row(Modifier.padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                val state = filters["state"] ?: "open"
                Row(
                    Modifier.weight(1f).clip(RoundedCornerShape(19.dp)).background(SlateDark800)
                        .border(1.dp, SlateDark600, RoundedCornerShape(19.dp)).padding(1.dp)
                ) {
                    THREAT_STATES.forEach { (value, label) ->
                        val selected = value == state
                        Box(
                            contentAlignment = Alignment.Center,
                            modifier = Modifier.weight(1f).height(34.dp).clip(RoundedCornerShape(17.dp))
                                .background(if (selected) SlateDark600 else Color.Transparent)
                                .clickable { onFilters(if (value == "open") filters - "state" else filters + ("state" to value)) }
                        ) {
                            Text(tr(label), fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = if (selected) TextPrimary else TextMuted)
                        }
                    }
                }
                fields.firstOrNull { it.key == "window" }?.let { ChoiceChip(it, filters, onFilters, showDefault = true) }
                IconButton(onClick = { editing = true }) {
                    Icon(Icons.Default.Tune, contentDescription = tr("Filters"), tint = if (filters.keys.any { it != "state" && it != "window" }) CyberBlue else TextMuted)
                }
            }
        } else {
            if (tab.searchable) SearchPill(tab, query.search, onSearch)
            val chipFields = fields.filter { it.options.isNotEmpty() }
            val textFields = fields.filter { it.options.isEmpty() }
            if (fields.isNotEmpty()) {
                Row(
                    Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    // Sort first, then the choices, then any free-text filter that is set.
                    chipFields.sortedBy { if (it.key == "sort") 0 else 1 }.forEach { ChoiceChip(it, filters, onFilters) }
                    textFields.forEach { field ->
                        filters[field.key]?.let { value ->
                            FilterChipShape(label = "${tr(field.label)} · $value", applied = true, onClick = { editing = true }, onClear = { onFilters(filters - field.key) })
                        }
                    }
                    if (textFields.any { it.key !in filters }) {
                        FilterChipShape(label = tr("More filters"), applied = false, onClick = { editing = true })
                    }
                }
            }
        }
    }
    if (editing) {
        WorkbenchFilterSheet(tab.displayName(), fields, filters - "state", error, onRetry = { retry++ }, onDismiss = { editing = false }) {
            editing = false
            onFilters(filters["state"]?.let { state -> it + ("state" to state) } ?: it)
        }
    }
}

@Composable
private fun SearchPill(tab: WorkbenchTab, value: String, onSearch: (String) -> Unit) {
    val strings = LocalStrings.current
    val placeholder = when (tab) {
        WorkbenchTab.ACTORS, WorkbenchTab.MALWARE, WorkbenchTab.TOOLS, WorkbenchTab.CAMPAIGNS -> tr("Name or alias")
        WorkbenchTab.CVES -> strings.searchVulnerabilities
        WorkbenchTab.TTPS -> strings.searchTechniques
        else -> tab.displayName().let { tr("Search {0}", if (strings.language == "en") it.lowercase(Locale.US) else it) }
    }
    val focus = LocalFocusManager.current
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .padding(horizontal = 16.dp)
            .fillMaxWidth()
            .height(44.dp)
            .clip(RoundedCornerShape(22.dp))
            .background(SlateDark800)
            .border(1.dp, SlateDark600, RoundedCornerShape(22.dp))
            .padding(start = 14.dp, end = 4.dp)
    ) {
        Icon(Icons.Default.Search, contentDescription = null, tint = TextMuted, modifier = Modifier.size(18.dp))
        Spacer(Modifier.width(10.dp))
        Box(Modifier.weight(1f)) {
            if (value.isEmpty()) Text(placeholder, color = TextMuted, fontSize = 15.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            BasicTextField(
                value = value,
                onValueChange = onSearch,
                singleLine = true,
                textStyle = TextStyle(color = TextPrimary, fontSize = 15.sp),
                cursorBrush = SolidColor(CyberBlue),
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                keyboardActions = KeyboardActions(onSearch = { focus.clearFocus() }),
                modifier = Modifier.fillMaxWidth()
            )
        }
        if (value.isNotEmpty()) {
            IconButton(onClick = { onSearch("") }) { Icon(Icons.Default.Close, contentDescription = tr("Clear search"), tint = TextMuted) }
        }
    }
}

/** A filter with fixed choices as a chip: its chosen value (or its name) and a menu of the choices. A chosen filter other than sort can be cleared from its ✕. */
@Composable
private fun ChoiceChip(field: WorkbenchFilter, filters: Map<String, String>, onFilters: (Map<String, String>) -> Unit, showDefault: Boolean = false) {
    var open by remember { mutableStateOf(false) }
    val value = filters[field.key]
    val chosen = field.options.find { it.value == value }?.let { tr(it.label) } ?: value
    val label = chosen ?: if (showDefault) tr(field.defaultLabel) else tr(field.label)
    Box {
        FilterChipShape(
            label = label,
            applied = value != null,
            dropdown = value == null || field.key == "sort" || showDefault,
            onClick = { open = true },
            onClear = if (value != null && field.key != "sort" && !showDefault) ({ onFilters(filters - field.key) }) else null
        )
        DropdownMenu(open, onDismissRequest = { open = false }) {
            DropdownMenuItem(text = { Text(tr(field.defaultLabel)) }, onClick = { open = false; onFilters(filters - field.key) })
            field.options.forEach { choice ->
                DropdownMenuItem(text = { Text(tr(choice.label)) }, onClick = { open = false; onFilters(filters + (field.key to choice.value)) })
            }
        }
    }
}

@Composable
private fun FilterChipShape(label: String, applied: Boolean, onClick: () -> Unit, onClear: (() -> Unit)? = null, dropdown: Boolean = false) {
    val shape = RoundedCornerShape(17.dp)
    val color = if (applied) CyberBlue else TextSecondary
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .height(34.dp)
            .clip(shape)
            .background(if (applied) CyberBlue.copy(alpha = 0.12f) else Color.Transparent)
            .border(1.dp, if (applied) CyberBlue else SlateDark600, shape)
            .clickable(onClick = onClick)
            .padding(start = 12.dp, end = if (onClear != null || dropdown) 6.dp else 12.dp)
    ) {
        Text(label, fontSize = 13.sp, fontWeight = FontWeight.Medium, color = color, maxLines = 1)
        if (dropdown) Icon(Icons.Default.ArrowDropDown, contentDescription = null, tint = color, modifier = Modifier.size(18.dp))
        if (onClear != null) {
            Icon(
                Icons.Default.Close,
                contentDescription = tr("Remove {0} filter", label),
                tint = color,
                modifier = Modifier.padding(start = 2.dp).size(16.dp).clip(RoundedCornerShape(8.dp)).clickable(onClick = onClear)
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun WorkbenchFilterSheet(
    title: String, fields: List<WorkbenchFilter>, applied: Map<String, String>,
    error: String?, onRetry: () -> Unit, onDismiss: () -> Unit, onApply: (Map<String, String>) -> Unit
) {
    var draft by rememberSaveable { mutableStateOf(HashMap(applied)) }
    fun change(key: String, value: String) {
        draft = HashMap(draft).apply { if (value.isEmpty()) remove(key) else put(key, value) }
    }
    ModalBottomSheet(onDismissRequest = onDismiss, containerColor = SlateDark800,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        Column(Modifier.fillMaxWidth().imePadding().padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(tr("{0} filters", title), color = TextPrimary, fontWeight = FontWeight.Bold)
            if (error != null) {
                Text(error, color = TextPrimary)
                TextButton(onClick = onRetry) { Text(tr("Retry loading filter options")) }
            }
            Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)) {
                fields.forEach { field ->
                    if (field.options.isEmpty()) {
                        OutlinedTextField(draft[field.key].orEmpty(), { change(field.key, it) },
                            label = { Text(tr(field.label)) }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                            placeholder = if (field.key.startsWith("ctx:")) ({ Text(tr("Text, comparison, * for present, ! for missing")) }) else null)
                    } else {
                        var expanded by remember { mutableStateOf(false) }
                        val value = field.options.find { it.value == draft[field.key] }?.let { tr(it.label) } ?: draft[field.key] ?: tr(field.defaultLabel)
                        Column {
                            OutlinedButton(onClick = { expanded = true }, modifier = Modifier.fillMaxWidth()) {
                                Text("${tr(field.label)} · $value", Modifier.weight(1f))
                                Icon(Icons.Default.ArrowDropDown, contentDescription = null)
                            }
                            DropdownMenu(expanded, onDismissRequest = { expanded = false }) {
                                DropdownMenuItem(text = { Text(tr(field.defaultLabel)) },
                                    onClick = { change(field.key, ""); expanded = false })
                                field.options.forEach { choice ->
                                    DropdownMenuItem(text = { Text(tr(choice.label)) },
                                        onClick = { change(field.key, choice.value); expanded = false })
                                }
                            }
                        }
                    }
                }
            }
            Row(Modifier.fillMaxWidth().padding(bottom = 16.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                TextButton(onClick = { draft = hashMapOf() }, enabled = draft.isNotEmpty()) { Text(tr("Reset filters")) }
                Button(onClick = { onApply(draft.mapValues { it.value.trim() }.filterValues { it.isNotBlank() }) }) {
                    Text(tr("Apply filters"))
                }
            }
        }
    }
}
