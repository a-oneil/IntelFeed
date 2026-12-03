package com.example.intelfeed.ui.entity

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.ExperimentalMaterial3Api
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.intelfeed.data.model.RelationshipEvidence
import com.example.intelfeed.data.repository.IntelFeedRepository
import com.example.intelfeed.theme.CyberBlue
import com.example.intelfeed.theme.SlateDark800
import com.example.intelfeed.theme.TextPrimary
import com.example.intelfeed.theme.TextSecondary
import com.example.intelfeed.ui.ErrorText
import com.example.intelfeed.ui.components.CardSurface
import com.example.intelfeed.ui.components.ErrorState
import com.example.intelfeed.ui.i18n.tr
import com.example.intelfeed.ui.components.InlineLoading

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RelationshipEvidenceSheet(
    id: String, repository: IntelFeedRepository, onDismiss: () -> Unit, onOpenEntry: (String) -> Unit
) {
    var evidence by remember(id) { mutableStateOf<RelationshipEvidence?>(null) }
    var error by remember(id) { mutableStateOf<String?>(null) }
    var retry by remember { mutableIntStateOf(0) }
    LaunchedEffect(id, retry) {
        error = null
        repository.getRelationshipEvidence(id).fold({ evidence = it }, { error = ErrorText.describe(it) })
    }
    ModalBottomSheet(onDismissRequest = onDismiss, containerColor = SlateDark800,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        LazyColumn(Modifier.fillMaxWidth(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            item { Text(tr("Relationship evidence"), color = TextPrimary, fontWeight = FontWeight.Bold) }
            val data = evidence
            when {
                error != null -> item { ErrorState(error.orEmpty(), onRetry = { retry++ }) }
                data == null -> item { InlineLoading() }
                else -> {
                    item {
                        val count = if (data.articleCount > data.articles.size) tr("Showing {0} of {1} articles", data.articles.size, data.articleCount)
                            else tr(if (data.articleCount == 1) "{0} article" else "{0} articles", data.articleCount)
                        Text(listOfNotNull(count, data.verdict).joinToString(" · "), color = CyberBlue)
                    }
                    items(data.articles, key = { it.entryId }) { article ->
                        CardSurface {
                            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text(article.title, color = TextPrimary, fontWeight = FontWeight.SemiBold)
                                Text(article.feedTitle, color = TextSecondary)
                                (listOfNotNull(article.analysisSentence) + article.passages).distinct().forEach {
                                    Text("“$it”", color = TextPrimary)
                                }
                                if (article.passages.isEmpty() && article.analysisSentence.isNullOrBlank()) {
                                    article.sourceOnly?.let { Text(tr("Source entity · {0}", it), color = TextSecondary) }
                                    article.targetOnly?.let { Text(tr("Target entity · {0}", it), color = TextSecondary) }
                                }
                                TextButton(onClick = { onOpenEntry(article.entryId) }) { Text(tr("Read article")) }
                            }
                        }
                    }
                    item { Text(if (data.reviews.isEmpty()) tr("No reviews yet") else tr("Reviews ({0})", data.reviews.size), color = TextPrimary, fontWeight = FontWeight.Bold) }
                    items(data.reviews) { review ->
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(listOfNotNull(review.reviewer, review.verdict, review.confidence).joinToString(" · "), color = CyberBlue)
                            if (!review.counted) Text(tr("Excluded from the verdict"), color = TextSecondary)
                            review.reason?.let { Text(it, color = TextPrimary) }
                            review.quote?.let { Text("“$it”", color = TextSecondary) }
                            review.entryId?.let { id -> TextButton(onClick = { onOpenEntry(id) }) { Text(review.entryTitle ?: tr("Read article")) } }
                        }
                    }
                }
            }
        }
    }
}
