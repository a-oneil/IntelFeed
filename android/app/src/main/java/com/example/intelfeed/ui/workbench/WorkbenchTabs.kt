package com.example.intelfeed.ui.workbench

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.intelfeed.theme.SlateDark700
import com.example.intelfeed.theme.SlateDark800
import com.example.intelfeed.theme.SlateDark900
import com.example.intelfeed.theme.TextMuted
import com.example.intelfeed.theme.TextPrimary
import com.example.intelfeed.ui.WorkbenchTab
import com.example.intelfeed.ui.i18n.tr
import com.example.intelfeed.ui.i18n.LocalStrings

@Composable
internal fun WorkbenchTab.displayName(): String {
    val strings = LocalStrings.current
    return when (this) {
        WorkbenchTab.ACTORS -> strings.tabThreatActors
        WorkbenchTab.MALWARE -> strings.tabMalware
        WorkbenchTab.CVES -> strings.tabVulnerabilities
        WorkbenchTab.TTPS -> strings.tabTechniques
        else -> tr(label)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun WorkbenchTabs(
    tabs: List<WorkbenchTab>, selected: WorkbenchTab, accent: Color, onSelect: (WorkbenchTab) -> Unit
) {
    PrimaryScrollableTabRow(
        selectedTabIndex = tabs.indexOf(selected).coerceAtLeast(0),
        edgePadding = 12.dp,
        containerColor = SlateDark900,
        contentColor = accent,
        divider = { HorizontalDivider(color = SlateDark700) }
    ) {
        tabs.forEach { tab ->
            Tab(
                selected = tab == selected,
                onClick = { onSelect(tab) },
                selectedContentColor = accent,
                unselectedContentColor = TextMuted,
                text = { Text(tab.displayName(), maxLines = 1, fontWeight = if (tab == selected) FontWeight.Bold else FontWeight.Medium) }
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun WorkbenchTabPicker(
    tabs: List<WorkbenchTab>, selected: WorkbenchTab, onSelect: (WorkbenchTab) -> Unit, onRequirements: () -> Unit
) {
    var open by rememberSaveable { mutableStateOf(false) }
    TextButton(onClick = { open = true }) {
        Text(tr("All tabs"))
        Icon(Icons.Default.ArrowDropDown, contentDescription = null)
    }
    if (!open) return

    var search by rememberSaveable { mutableStateOf("") }
    val query = search.trim()
    val matches = tabs.map { it to it.displayName() }.filter { (_, label) -> label.contains(query, ignoreCase = true) }
    val requirements = tr("Requirements")
    val showRequirements = requirements.contains(query, ignoreCase = true)

    ModalBottomSheet(
        onDismissRequest = { open = false },
        containerColor = SlateDark800,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ) {
        Column(Modifier.fillMaxWidth().imePadding().padding(horizontal = 16.dp).padding(bottom = 16.dp)) {
            OutlinedTextField(
                value = search,
                onValueChange = { search = it },
                label = { Text(tr("Find a tab")) },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            LazyColumn(Modifier.fillMaxWidth().weight(1f, fill = false)) {
                items(matches, key = { it.first.name }) { (tab, label) ->
                    Row(
                        Modifier.fillMaxWidth().selectable(selected = tab == selected, role = Role.RadioButton) {
                            open = false
                            onSelect(tab)
                        }.heightIn(min = 48.dp).padding(horizontal = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(label, modifier = Modifier.weight(1f), color = TextPrimary)
                        if (tab == selected) Icon(Icons.Default.Check, contentDescription = null)
                    }
                }
                if (showRequirements) {
                    item {
                        Row(
                            Modifier.fillMaxWidth().clickable(role = Role.Button) {
                                open = false
                                onRequirements()
                            }.heightIn(min = 48.dp).padding(horizontal = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(requirements, color = TextPrimary)
                            Icon(Icons.AutoMirrored.Filled.ArrowForward, contentDescription = null)
                        }
                    }
                } else if (matches.isEmpty()) {
                    item { Text(tr("No matching tabs"), modifier = Modifier.padding(12.dp), color = TextMuted) }
                }
            }
        }
    }
}
