package com.example.intelfeed.ui.workbench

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
import androidx.compose.material3.InputChip
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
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
import com.example.intelfeed.theme.SlateDark700
import com.example.intelfeed.theme.SlateDark800
import com.example.intelfeed.theme.TextMuted
import com.example.intelfeed.theme.TextPrimary
import com.example.intelfeed.theme.TextSecondary
import com.example.intelfeed.ui.ErrorText
import com.example.intelfeed.ui.WorkbenchTab
import com.example.intelfeed.ui.i18n.LocalStrings
import com.example.intelfeed.ui.i18n.tr
import java.util.Locale

@Composable
internal fun WorkbenchQueryBar(
    tab: WorkbenchTab, accent: Color, query: WorkbenchQuery, onSearch: (String) -> Unit,
    onFilters: (Map<String, String>) -> Unit,
    loadFields: suspend (WorkbenchTab) -> Result<List<WorkbenchFilter>>
) {
    val filters = query.filters
    var available by remember(tab) { mutableStateOf(tab.filterFields()) }
    val fields = remember(available, filters) {
        // An instance can disable an enrichment source while its filter is still applied.
        available + filters.keys.filter { key -> available.none { it.key == key } }
            .map { WorkbenchFilter(it, it.substringAfterLast(':')) }
    }
    var editing by rememberSaveable(tab) { mutableStateOf(false) }
    var loaded by remember(tab) { mutableStateOf(false) }
    var error by remember(tab) { mutableStateOf<String?>(null) }
    var retry by remember(tab) { mutableIntStateOf(0) }
    LaunchedEffect(tab, editing, filters.isNotEmpty(), retry) {
        if (!loaded && (editing || filters.isNotEmpty())) {
            error = null
            loadFields(tab).fold({ available = it; loaded = true }, { error = ErrorText.describe(it) })
        }
    }
    if (tab.searchable || fields.isNotEmpty()) {
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 4.dp, bottom = 4.dp),
            horizontalArrangement = Arrangement.End,
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (tab.searchable) {
                val strings = LocalStrings.current
                val placeholder = when (tab) {
                    WorkbenchTab.ACTORS -> strings.searchThreatActors
                    WorkbenchTab.MALWARE -> strings.searchMalware
                    WorkbenchTab.CVES -> strings.searchVulnerabilities
                    WorkbenchTab.TTPS -> strings.searchTechniques
                    else -> tab.displayName().let { tr("Search {0}", if (strings.language == "en") it.lowercase(Locale.US) else it) }
                }
                val focus = LocalFocusManager.current
                OutlinedTextField(
                    value = query.search,
                    onValueChange = onSearch,
                    modifier = Modifier.weight(1f),
                    placeholder = { Text(placeholder, color = TextMuted, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    leadingIcon = { Icon(Icons.Default.Search, contentDescription = null, tint = TextSecondary) },
                    trailingIcon = if (query.search.isNotEmpty()) ({
                        IconButton(onClick = { onSearch("") }) {
                            Icon(Icons.Default.Close, contentDescription = tr("Clear search"), tint = TextMuted)
                        }
                    }) else null,
                    singleLine = true,
                    shape = RoundedCornerShape(10.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = accent,
                        unfocusedBorderColor = SlateDark700,
                        focusedContainerColor = SlateDark800,
                        unfocusedContainerColor = SlateDark800,
                        focusedTextColor = TextPrimary,
                        unfocusedTextColor = TextPrimary
                    ),
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                    keyboardActions = KeyboardActions(onSearch = { focus.clearFocus() })
                )
            }
            if (fields.isNotEmpty()) {
                TextButton(onClick = { editing = true }) {
                    Icon(Icons.Default.Tune, contentDescription = null)
                    Text(if (filters.isEmpty()) tr("Filters") else tr("Filters ({0})", filters.size), modifier = Modifier.padding(start = 4.dp))
                }
            }
        }
    }
    if (filters.isNotEmpty()) {
        Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            fields.forEach { field ->
                filters[field.key]?.let { value ->
                    val label = field.options.find { it.value == value }?.let { tr(it.label) } ?: value
                    InputChip(selected = true, onClick = { onFilters(filters - field.key) },
                        label = { Text("${tr(field.label)} · $label") },
                        trailingIcon = { Icon(Icons.Default.Close, contentDescription = tr("Remove {0} filter", tr(field.label))) })
                }
            }
        }
    }
    if (editing) {
        WorkbenchFilterSheet(tab.displayName(), fields, filters, error, onRetry = { retry++ }, onDismiss = { editing = false }) {
            editing = false
            onFilters(it)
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
