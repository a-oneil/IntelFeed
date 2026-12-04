package com.example.intelfeed.ui.entity

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.intelfeed.theme.TextPrimary
import com.example.intelfeed.theme.TextSecondary
import com.example.intelfeed.ui.components.CodeBlock
import com.example.intelfeed.ui.components.ErrorState
import com.example.intelfeed.ui.components.InlineLoading
import com.example.intelfeed.ui.components.SectionHeader
import com.example.intelfeed.ui.i18n.tr

internal fun LazyListScope.ruleHistoryTab(state: EntityUiState, retry: () -> Unit, openLink: (String) -> Unit) {
    val versions = state.ruleVersions
    val commits = state.ruleCommits
    if (versions.data?.isEmpty() == true && commits.data?.commits?.isEmpty() == true) {
        item { Text(tr("No history recorded for this rule."), Modifier.padding(16.dp), color = TextSecondary) }
        return
    }
    // A half that loaded empty shows nothing; one that is loading or failed says so under its own heading.
    if (versions.data?.isEmpty() != true) {
        item { SectionHeader(tr("Saved versions")) }
        historyStatus(versions, retry)
        items(versions.data.orEmpty(), key = { "version-${it.id}" }) { version ->
            var expanded by rememberSaveable(version.id) { mutableStateOf(false) }
            Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp)) {
                Text(tr("Version {0} · {1}", version.number, version.createdAt.take(10)), color = TextPrimary, fontWeight = FontWeight.Bold)
                version.description?.let { Text(it, color = TextSecondary) }
                TextButton(onClick = { expanded = !expanded }) { Text(tr(if (expanded) "Hide rule" else "View saved rule")) }
                if (expanded) CodeBlock(version.content)
            }
        }
    }
    if (commits.data?.commits?.isEmpty() != true) {
        item { SectionHeader(listOfNotNull(tr("Upstream history"), commits.data?.repo?.takeIf { it.isNotBlank() }).joinToString(" · ")) }
        historyStatus(commits, retry)
        items(commits.data?.commits.orEmpty()) { commit ->
            Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                commit.message?.let { Text(it, color = TextPrimary) }
                Text(listOfNotNull(commit.shortSha.takeIf { it.isNotBlank() }, commit.author, commit.date?.take(10)).joinToString(" · "), color = TextSecondary)
                commit.url?.let { url -> TextButton(onClick = { openLink(url) }) { Text(tr("View commit")) } }
            }
        }
    }
}

private fun LazyListScope.historyStatus(part: HistoryPart<*>, retry: () -> Unit) {
    if (part.data != null) return
    item { if (part.error == null) InlineLoading() else ErrorState(part.error, onRetry = retry) }
}
