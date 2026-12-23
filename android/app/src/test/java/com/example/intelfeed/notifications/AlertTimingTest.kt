package com.example.intelfeed.notifications

import com.example.intelfeed.data.model.EntryItem
import com.example.intelfeed.util.DateUtils
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AlertTimingTest {
    private val lastCheck = DateUtils.parseIsoMillis("2026-09-23T12:00:00Z")

    @Test fun articleIngestedAfterTheLastCheckIsNewEvenIfPublishedBefore() {
        // Published an hour before the check, fetched from its feed five minutes after it.
        val entry = EntryItem(id = "a", publishedAt = "2026-09-23T11:00:00Z", createdAt = "2026-09-23T12:05:00Z")
        assertTrue(AlertTiming.arrivedAtMs(entry) > lastCheck)
    }

    @Test fun missingIngestTimeFallsBackToPublishTime() {
        val entry = EntryItem(id = "a", publishedAt = "2026-09-23T11:00:00Z")
        assertEquals(DateUtils.parseIsoMillis("2026-09-23T11:00:00Z"), AlertTiming.arrivedAtMs(entry))
    }

    @Test fun anOldArticleThatArrivesLateIsNotRecent() {
        val entry = EntryItem(id = "a", publishedAt = "2025-09-25T00:00:00Z", createdAt = "2026-09-23T11:59:00Z")
        assertFalse(AlertTiming.isRecent(entry, lastCheck))
    }

    @Test fun recentEndsTwoDaysAfterPublishing() {
        assertTrue(AlertTiming.isRecent(EntryItem(id = "a", publishedAt = "2026-09-21T12:00:00Z"), lastCheck))
        assertFalse(AlertTiming.isRecent(EntryItem(id = "a", publishedAt = "2026-09-21T11:59:59Z"), lastCheck))
    }

    @Test fun anUndatedArticleGoesByItsIngestTime() {
        assertTrue(AlertTiming.isRecent(EntryItem(id = "a", createdAt = "2026-09-23T11:00:00Z"), lastCheck))
        assertFalse(AlertTiming.isRecent(EntryItem(id = "a", createdAt = "2026-09-20T11:00:00Z"), lastCheck))
        assertTrue(AlertTiming.isRecent(EntryItem(id = "a"), lastCheck))
    }
}
