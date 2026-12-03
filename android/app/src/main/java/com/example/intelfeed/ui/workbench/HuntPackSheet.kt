package com.example.intelfeed.ui.workbench

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.SheetValue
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.intelfeed.data.model.EntityType
import com.example.intelfeed.data.model.HuntPackResponse
import com.example.intelfeed.data.repository.IntelFeedRepository
import com.example.intelfeed.theme.CyberAmber
import com.example.intelfeed.theme.CyberBlue
import com.example.intelfeed.theme.SlateDark800
import com.example.intelfeed.theme.TextPrimary
import com.example.intelfeed.theme.TextSecondary
import com.example.intelfeed.ui.ErrorText
import com.example.intelfeed.ui.components.CardSurface
import com.example.intelfeed.ui.components.CodeBlock
import com.example.intelfeed.ui.components.ErrorState
import com.example.intelfeed.ui.components.InlineLoading
import com.example.intelfeed.ui.entity.EntityRef
import com.example.intelfeed.ui.i18n.LocalStrings
import com.example.intelfeed.ui.i18n.tr
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

val EntityType.supportsHuntPack: Boolean get() = this in setOf(
    EntityType.THREAT_ACTOR, EntityType.MALWARE, EntityType.CVE, EntityType.TTP, EntityType.TOOL, EntityType.CAMPAIGN
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HuntPackSheet(
    entity: EntityRef, window: String, repository: IntelFeedRepository,
    // A ViewModel's scope, so leaving the screen doesn't cancel a draft request or a package download halfway.
    scope: CoroutineScope,
    onDismiss: () -> Unit
) {
    var response by remember(entity, window) { mutableStateOf<HuntPackResponse?>(null) }
    var error by remember(entity, window) { mutableStateOf<String?>(null) }
    var submitting by remember { mutableStateOf(false) }
    val strings = LocalStrings.current
    val resolver = LocalContext.current.contentResolver
    var saving by remember { mutableStateOf(false) }
    var exportStatus by remember(entity) { mutableStateOf<String?>(null) }
    val savePackage = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/zip")) { uri ->
        if (uri != null) {
            saving = true
            exportStatus = null
            scope.launch {
                repository.saveHuntPackage(entity.type.key, entity.id) {
                    requireNotNull(resolver.openOutputStream(uri, "wt")) { strings.tr("Could not open the selected file.") }
                }.fold({ exportStatus = strings.tr("Hunt package saved.") }, { exportStatus = ErrorText.describe(it) })
                saving = false
            }
        }
    }
    var refresh by remember { mutableIntStateOf(0) }
    LaunchedEffect(entity, window, refresh) {
        error = null
        do {
            val result = repository.getHuntPack(entity.type.key, entity.id, window)
            result.fold({ response = it }, { error = ErrorText.describe(it) })
            if (result.getOrNull()?.status != "drafting") break
            delay(4_000)
        } while (true)
    }
    // Refuse to hide while saving. Ignoring onDismissRequest alone isn't enough: by then a swipe has
    // already hidden the sheet, which would leave an invisible sheet blocking the screen.
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true,
        confirmValueChange = { it != SheetValue.Hidden || !saving })
    ModalBottomSheet(onDismissRequest = { if (!saving) onDismiss() }, containerColor = SlateDark800, sheetState = sheetState) {
        LazyColumn(Modifier.fillMaxWidth(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            item {
                Text(entity.name, color = TextPrimary, fontWeight = FontWeight.Bold)
                val period = if (window == "all") tr("All time") else tr("{0} days", window.removeSuffix("d"))
                Text(listOfNotNull(tr("Hunt pack"), period, response?.languageName).joinToString(" · "), color = CyberBlue)
                TextButton(enabled = !saving, onClick = {
                    val name = entity.name.replace(Regex("[^\\p{L}\\p{N}._-]+"), "-").trim('-').take(100)
                    savePackage.launch("${name.ifBlank { "IntelFeed" }}-hunt-package.zip")
                }) { Text(tr(if (saving) "Saving package…" else "Save hunt package (.zip)")) }
                exportStatus?.let { Text(it, color = TextSecondary) }
            }
            error?.let { item { ErrorState(it, onRetry = { refresh++ }) } }
            val data = response
            if (data == null && error == null) item { InlineLoading() }
            if (data != null) {
                item {
                    when (data.status) {
                        "drafting" -> Text(tr("Drafting hunt hypotheses…"), color = TextSecondary)
                        "failed" -> Text(data.error ?: tr("The last draft failed."), color = CyberAmber)
                        "none" -> Text(tr("No hunt pack for this scope yet."), color = TextSecondary)
                    }
                    if (data.status != "drafting" && error == null) {
                        TextButton(enabled = !submitting, onClick = {
                            submitting = true
                            scope.launch {
                                repository.draftHuntPack(entity.type.key, entity.id, window, more = data.pack != null).fold(
                                    { response = it; refresh++ }, { error = ErrorText.describe(it) })
                                submitting = false
                            }
                        }) { Text(tr(if (data.pack == null) "Draft hunt pack" else "Draft more hypotheses")) }
                    }
                }
                items(data.pack?.hypotheses.orEmpty()) { hunt ->
                    CardSurface {
                        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(hunt.title, color = TextPrimary, fontWeight = FontWeight.Bold)
                            Text(hunt.hypothesis, color = TextSecondary)
                            hunt.evidence?.takeIf { it.isNotBlank() }?.let { Text(it, color = TextSecondary) }
                            hunt.logSource?.takeIf { it.isNotBlank() }?.let { Text(tr("Log source · {0}", it), color = TextSecondary) }
                            hunt.sourceName?.let { name ->
                                val availability = when (hunt.sourceHave) { true -> tr("Collected"); false -> tr("Missing"); null -> null }
                                Text(listOfNotNull(name, availability).joinToString(" · "), color = TextSecondary)
                            }
                            if (hunt.telemetry.isNotEmpty()) {
                                Text(tr(if (hunt.runnable) "Required telemetry available" else "Missing required telemetry"),
                                    color = if (hunt.runnable) CyberBlue else CyberAmber)
                            }
                            hunt.telemetry.forEach { Text("${it.source} · ${tr(if (it.have) "Collected" else "Missing")}", color = if (it.have) CyberBlue else CyberAmber) }
                            if (hunt.query.isNotBlank()) SelectionContainer { CodeBlock(hunt.query) }
                            hunt.queryNotes?.takeIf { it.isNotBlank() }?.let { Text(it, color = TextSecondary) }
                            hunt.falsePositives?.takeIf { it.isNotBlank() }?.let { Text(tr("False positives · {0}", it), color = TextSecondary) }
                        }
                    }
                }
            }
        }
    }
}
