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

internal fun LazyListScope.ruleHistoryTab(state: EntityUiState, retry: () -> Unit, openLink: (String) -> Unit) {
    val history = state.ruleHistory
    if (history == null) {
        item {
            val error = state.ruleHistoryError
            if (error == null) InlineLoading() else ErrorState(error, onRetry = retry)
        }
        return
    }
    if (history.versions.isEmpty() && history.upstream.commits.isEmpty()) {
        item { Text("No history recorded for this rule.", Modifier.padding(16.dp), color = TextSecondary) }
        return
    }
    if (history.versions.isNotEmpty()) {
        item { SectionHeader("Saved versions") }
        items(history.versions, key = { "version-${it.id}" }) { version ->
            var expanded by rememberSaveable(version.id) { mutableStateOf(false) }
            Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp)) {
                Text("Version ${version.number} · ${version.createdAt.take(10)}", color = TextPrimary, fontWeight = FontWeight.Bold)
                version.description?.let { Text(it, color = TextSecondary) }
                TextButton(onClick = { expanded = !expanded }) { Text(if (expanded) "Hide rule" else "View saved rule") }
                if (expanded) CodeBlock(version.content)
            }
        }
    }
    if (history.upstream.commits.isNotEmpty()) {
        item { SectionHeader(listOfNotNull("Upstream history", history.upstream.repo?.takeIf { it.isNotBlank() }).joinToString(" · ")) }
        items(history.upstream.commits) { commit ->
            Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                commit.message?.let { Text(it, color = TextPrimary) }
                Text(listOfNotNull(commit.shortSha.takeIf { it.isNotBlank() }, commit.author, commit.date?.take(10)).joinToString(" · "), color = TextSecondary)
                commit.url?.let { url -> TextButton(onClick = { openLink(url) }) { Text("View commit") } }
            }
        }
    }
}
