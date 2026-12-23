package com.example.intelfeed.notifications

import com.example.intelfeed.data.model.EntryItem
import com.example.intelfeed.data.model.StoryThread
import org.junit.Assert.assertEquals
import org.junit.Test

class PriorityAlertsTest {
    private fun article(id: String, score: Double, read: Boolean = false) =
        EntryItem(id = id, title = id, priorityScore = score, isRead = read)

    private fun story(slug: String, score: Double, members: List<String>) =
        EntryItem(id = "thread:$slug", title = slug, priorityScore = score, thread = StoryThread(slug = slug, entryIds = members))

    @Test fun everyUnreadRowAtOrAboveTheCutOffAlerts() {
        val rows = (1..8).map { article("a$it", 9.0) } + article("read", 9.9, read = true) + article("low", 8.9)
        val outcome = PriorityAlerts.plan(rows, cutoff = 9.0, notified = emptySet())
        assertEquals((1..8).map { "a$it" }, outcome.alerts.map { it.id })
        assertEquals((1..8).map { "e:a$it" }, outcome.record)
    }

    @Test fun anArticleAlertsOnlyOnce() {
        val outcome = PriorityAlerts.plan(listOf(article("a", 10.0), article("a", 10.0)), 9.5, notified = setOf("e:b"))
        assertEquals(listOf("a"), outcome.alerts.map { it.id })
        assertEquals(emptyList<EntryItem>(), PriorityAlerts.plan(listOf(article("a", 10.0)), 9.5, setOf("e:a")).alerts)
    }

    @Test fun aStoryAlertsOnceHoweverMuchItGrows() {
        val first = PriorityAlerts.plan(listOf(story("s", 9.8, listOf("m1"))), 9.5, emptySet())
        assertEquals(listOf("thread:s"), first.alerts.map { it.id })
        assertEquals(listOf("t:s", "e:m1"), first.record)

        val grown = PriorityAlerts.plan(listOf(story("s", 10.0, listOf("m1", "m2"))), 9.5, first.record.toSet())
        assertEquals(emptyList<EntryItem>(), grown.alerts)
        assertEquals(listOf("e:m2"), grown.record)
    }

    @Test fun aStoryDoesNotRepeatAnArticleThatAlreadyAlerted() {
        val outcome = PriorityAlerts.plan(listOf(story("s", 9.8, listOf("m1", "m2"))), 9.5, setOf("e:m1"))
        assertEquals(emptyList<EntryItem>(), outcome.alerts)
        assertEquals(listOf("t:s", "e:m2"), outcome.record)
    }

    @Test fun anArticleOfAnAlertedStoryDoesNotAlertOnItsOwn() {
        val outcome = PriorityAlerts.plan(listOf(article("m1", 9.9)), 9.5, setOf("t:s", "e:m1"))
        assertEquals(emptyList<EntryItem>(), outcome.alerts)
    }

    @Test fun aBaselineRecordsWithoutAlerting() {
        val outcome = PriorityAlerts.plan(listOf(article("a", 9.6), story("s", 9.7, listOf("m1"))), 9.5, emptySet(), baseline = true)
        assertEquals(emptyList<EntryItem>(), outcome.alerts)
        assertEquals(listOf("e:a", "t:s", "e:m1"), outcome.record)
    }

    private val now = java.time.Instant.parse("2026-12-09T12:00:00Z").toEpochMilli()

    private fun pending(id: String, minutesAgo: Long) = article(id, 9.8).copy(
        awaitingStory = true,
        createdAt = java.time.Instant.ofEpochMilli(now - minutesAgo * 60_000).toString()
    )

    @Test fun anArticleWaitingForItsStoryCheckHoldsWithoutBeingRecorded() {
        val outcome = PriorityAlerts.plan(listOf(pending("a", 10)), 9.5, emptySet(), nowMs = now)
        assertEquals(emptyList<EntryItem>(), outcome.alerts)
        assertEquals(emptyList<String>(), outcome.record)
    }

    @Test fun onceCheckedAndFoldedTheHeldArticleOnlyAlertsAsItsStory() {
        val held = PriorityAlerts.plan(listOf(pending("a", 10)), 9.5, emptySet(), nowMs = now)
        val next = PriorityAlerts.plan(listOf(story("s", 9.8, listOf("a", "b"))), 9.5, held.record.toSet(), nowMs = now)
        assertEquals(listOf("thread:s"), next.alerts.map { it.id })
        assertEquals(emptyList<PriorityAlerts.Fold>(), next.folds)
    }

    @Test fun aHeldArticleAlertsAnywayAfterTheMaximumWait() {
        val outcome = PriorityAlerts.plan(listOf(pending("a", 181)), 9.5, emptySet(), nowMs = now)
        assertEquals(listOf("a"), outcome.alerts.map { it.id })
    }

    @Test fun aBaselineRecordsHeldArticlesToo() {
        val outcome = PriorityAlerts.plan(listOf(pending("a", 10)), 9.5, emptySet(), baseline = true, nowMs = now)
        assertEquals(listOf("e:a"), outcome.record)
    }

    @Test fun aStoryFormedFromArticlesThatAlertedFoldsThem() {
        val outcome = PriorityAlerts.plan(listOf(story("s", 9.8, listOf("m1", "m2", "m3"))), 9.5, setOf("e:m1", "e:m2"))
        assertEquals(emptyList<EntryItem>(), outcome.alerts)
        assertEquals(listOf("thread:s"), outcome.folds.map { it.story.id })
        assertEquals(listOf("m1", "m2"), outcome.folds.single().alertedEntryIds)
        assertEquals(listOf("t:s", "e:m3"), outcome.record)
    }

    @Test fun aStoryThatAlreadyAlertedDoesNotFoldAgain() {
        val outcome = PriorityAlerts.plan(listOf(story("s", 9.8, listOf("m1", "m2"))), 9.5, setOf("t:s", "e:m1"))
        assertEquals(emptyList<PriorityAlerts.Fold>(), outcome.folds)
    }

    private fun EntryItem.published(daysAgo: Long) =
        copy(publishedAt = java.time.Instant.ofEpochMilli(now - daysAgo * 86_400_000).toString())

    @Test fun anOldArticleWhoseScoreRisesDoesNotAlert() {
        val rows = listOf(article("old", 10.0).published(4), article("new", 9.6).published(1))
        val outcome = PriorityAlerts.plan(rows, 9.5, emptySet(), nowMs = now)
        assertEquals(listOf("new"), outcome.alerts.map { it.id })
        assertEquals(listOf("e:new"), outcome.record)
    }

    @Test fun anOldStoryAlertsOnceANewArticleJoinsIt() {
        val quiet = PriorityAlerts.plan(listOf(story("s", 9.8, listOf("m1")).published(5)), 9.5, emptySet(), nowMs = now)
        assertEquals(emptyList<EntryItem>(), quiet.alerts)
        assertEquals(emptyList<String>(), quiet.record)

        val active = PriorityAlerts.plan(listOf(story("s", 9.8, listOf("m1", "m2")).published(0)), 9.5, quiet.record.toSet(), nowMs = now)
        assertEquals(listOf("thread:s"), active.alerts.map { it.id })
    }

    @Test fun anOldStoryStillFoldsTheArticlesThatAlerted() {
        val outcome = PriorityAlerts.plan(listOf(story("s", 9.8, listOf("m1", "m2")).published(3)), 9.5, setOf("e:m1"), nowMs = now)
        assertEquals(listOf("m1"), outcome.folds.single().alertedEntryIds)
    }

    @Test fun aBaselineRecordsOldRowsToo() {
        val outcome = PriorityAlerts.plan(listOf(article("old", 9.9).published(9)), 9.5, emptySet(), baseline = true, nowMs = now)
        assertEquals(listOf("e:old"), outcome.record)
    }

    @Test fun cutOffIsClampedToTheSettingsRangeAndStep() {
        assertEquals(7.0, PriorityAlerts.clampCutoff(3.0), 0.0)
        assertEquals(10.0, PriorityAlerts.clampCutoff(12.0), 0.0)
        assertEquals(8.5, PriorityAlerts.clampCutoff(8.6), 0.0)
    }
}
