package com.example.intelfeed.ui.components

import com.example.intelfeed.data.model.AiResult
import com.example.intelfeed.data.model.articleSummary
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SummaryTextTest {

    @Test
    fun tldrStopsAtTheSecondTopLevelHeading() {
        val summary = "## TL;DR\nNemesIIS dominates.\n\n## Exploitation\nDetails.\n\n## Other\nMore."
        assertEquals("## TL;DR\nNemesIIS dominates.", summaryTldr(summary))
    }

    @Test
    fun tldrDropsTheRuleThatClosesTheSection() {
        val summary = "## TL;DR\nNemesIIS dominates.\n\n---\n\n## Exploitation\nDetails."
        assertEquals("## TL;DR\nNemesIIS dominates.", summaryTldr(summary))
        assertEquals("## TL;DR\nA - b.", summaryTldr("## TL;DR\nA - b.\n* * *\n## Next\nx"))
    }

    @Test
    fun aSummaryWithoutSectionsIsAllTldr() {
        val summary = "One paragraph.\n\n### Not a section\nStill TL;DR."
        assertEquals(summary, summaryTldr(summary))
    }

    @Test
    fun wordCountIgnoresLinkTargetsAndMarkup() {
        // "Read", "the", "**story**" → story, "[here]" → here; the URL is dropped.
        assertEquals(4, summaryWordCount("## Read the **story** [here](https://intelfeed.cc/?entry=abc-def)"))
    }

    private fun result(task: String, summary: String?, current: Boolean = true) = AiResult(
        taskName = task, isCurrent = current, modelName = "qwen3.5:9b",
        parsedResult = JsonObject(buildMap { if (summary != null) put("summary", JsonPrimitive(summary)) })
    )

    @Test
    fun articleSummaryIsTheCurrentEntryAnalysis() {
        val results = listOf(
            result("entry_analysis", "Old.", current = false),
            result("entry_validation", "Not this."),
            result("entry_analysis", "  The summary.  ")
        )
        val summary = results.articleSummary()!!
        assertEquals("The summary.", summary.text)
        assertEquals("qwen3.5:9b", summary.model)
    }

    @Test
    fun noSummaryWhenTheAnalysisHasNone() {
        assertNull(listOf(result("entry_analysis", "  ")).articleSummary())
        assertNull(listOf(result("entry_analysis", null)).articleSummary())
        assertNull(emptyList<AiResult>().articleSummary())
    }
}
