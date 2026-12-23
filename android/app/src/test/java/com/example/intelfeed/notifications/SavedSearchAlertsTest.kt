package com.example.intelfeed.notifications

import com.example.intelfeed.data.model.EntryItem
import com.example.intelfeed.data.repository.OffsetPage
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SavedSearchAlertsTest {
    private val now = java.time.Instant.parse("2026-12-23T12:00:00Z").toEpochMilli()
    private val checked = SavedSearchAlerts.searchKey("s1", "ivanti")

    // Search results give the publish date as epoch seconds and no arrival time.
    private fun hit(id: String, hoursAgo: Long, read: Boolean = false) =
        EntryItem(id = id, title = id, publishedAt = "${(now - hoursAgo * 3_600_000) / 1000}.0", isRead = read)

    private val offsets = mutableListOf<Int>()

    private suspend fun check(hits: List<EntryItem>, known: Set<String>, query: String = "ivanti") =
        SavedSearchAlerts.check("s1", query, known, now) { offset ->
            offsets += offset
            val page = hits.drop(offset).take(SavedSearchAlerts.PAGE_SIZE)
            Result.success(OffsetPage(page, hits.size, offset + page.size < hits.size, offset + page.size))
        }!!

    @Test fun aMatchPublishedBeforeTheLastCheckStillAlerts() = runTest {
        // Published ten hours ago, fetched or indexed only now.
        val outcome = check(listOf(hit("seen", 1), hit("late", 10)), setOf(checked, "m:seen"))
        assertEquals(listOf("late"), outcome.matches.map { it.id })
        assertTrue("m:late" in outcome.record)
    }

    @Test fun moreThanOnePageOfNewMatchesAllAlert() = runTest {
        val outcome = check((1..45).map { hit("a$it", 2) }, setOf(checked))
        assertEquals(45, outcome.matches.size)
        assertEquals(listOf(0, 20, 40), offsets)
    }

    @Test fun theScanStopsAtAPageWithNothingNew() = runTest {
        val hits = (1..60).map { hit("a$it", 2) }
        assertEquals(emptyList<EntryItem>(), check(hits, hits.map { "m:${it.id}" }.toSet() + checked).matches)
        assertEquals(listOf(0), offsets)
    }

    @Test fun oldAndReadMatchesDoNotAlert() = runTest {
        val outcome = check(listOf(hit("new", 1), hit("read", 2, read = true), hit("old", 72)), setOf(checked))
        assertEquals(listOf("new"), outcome.matches.map { it.id })
    }

    @Test fun theFirstCheckRecordsWithoutAlerting() = runTest {
        val first = check((1..30).map { hit("a$it", 2) }, emptySet())
        assertEquals(emptyList<EntryItem>(), first.matches)
        assertEquals(31, first.record.size)
        assertEquals(listOf("b"), check(listOf(hit("b", 1), hit("a1", 2)), first.record.toSet()).matches.map { it.id })
    }

    @Test fun editingTheQueryStartsOver() = runTest {
        assertEquals(emptyList<EntryItem>(), check(listOf(hit("a", 1)), setOf(checked), query = "fortinet").matches)
    }

    @Test fun anArticleThatAlreadyAlertedDoesNotAlertAgain() = runTest {
        assertEquals(emptyList<EntryItem>(), check(listOf(hit("a", 1)), setOf(checked, "e:a")).matches)
    }

    @Test fun aFailedPageGivesNothingSoTheSearchIsRetried() = runTest {
        assertNull(SavedSearchAlerts.check("s1", "ivanti", setOf(checked), now) { Result.failure(java.io.IOException("offline")) })
    }

    @Test fun theSortIsAddedOutsideTheQuery() {
        assertEquals("(ivanti OR signal:scoop) sort:newest", SavedSearchAlerts.newestFirst("ivanti OR signal:scoop"))
        assertEquals("(\"zero day\") sort:newest", SavedSearchAlerts.newestFirst("\"zero day"))
    }
}
