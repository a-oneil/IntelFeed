package com.example.intelfeed.notifications

import com.example.intelfeed.data.model.RansomwareDisclosure
import com.example.intelfeed.util.DateUtils
import org.junit.Assert.assertEquals
import org.junit.Test

class DisclosureAlertsTest {
    private val lastCheck = DateUtils.parseIsoMillis("2026-12-23T12:00:00Z")

    private fun posting(id: String, createdAt: String? = "2026-12-23T12:05:00Z", postedAt: String? = "2026-12-20T00:00:00Z") =
        RansomwareDisclosure(id = id, victimName = "Victim $id", groupName = "Qilin", createdAt = createdAt, postedAt = postedAt, watchReason = "watched group")

    @Test fun aPostingStoredAfterTheLastCheckAlertsEvenIfTheLeakSiteDatedItEarlier() {
        val plan = DisclosureAlerts.plan(listOf(posting("a")), lastCheck, emptySet())
        assertEquals(listOf("a"), plan.alerts.map { it.id })
        assertEquals(listOf("rw:a"), plan.record)
        assertEquals(0, plan.more)
    }

    @Test fun aPostingStoredBeforeTheLastCheckDoesNotAlert() {
        val plan = DisclosureAlerts.plan(listOf(posting("a", createdAt = "2026-12-23T11:00:00Z")), lastCheck, emptySet())
        assertEquals(emptyList<RansomwareDisclosure>(), plan.alerts)
        assertEquals(emptyList<String>(), plan.record)
    }

    @Test fun aPostingAlertsOnlyOnce() {
        val plan = DisclosureAlerts.plan(listOf(posting("a"), posting("a"), posting("b")), lastCheck, setOf("rw:b"))
        assertEquals(listOf("a"), plan.alerts.map { it.id })
    }

    @Test fun anOlderServerWithoutCreatedAtFallsBackToThePostingDate() {
        val fresh = posting("a", createdAt = null, postedAt = "2026-12-23T12:30:00Z")
        val old = posting("b", createdAt = null, postedAt = "2026-12-22T12:30:00Z")
        assertEquals(listOf("a"), DisclosureAlerts.plan(listOf(fresh, old), lastCheck, emptySet()).alerts.map { it.id })
    }

    @Test fun postingsBeyondTheLimitAreCountedAndStillRecorded() {
        val plan = DisclosureAlerts.plan((1..5).map { posting("p$it") }, lastCheck, emptySet())
        assertEquals(listOf("p1", "p2", "p3"), plan.alerts.map { it.id })
        assertEquals(2, plan.more)
        assertEquals(5, plan.record.size)
    }

    @Test fun textNamesTheVictimGroupAndWatch() {
        assertEquals("Leak-site hit: Victim a", DisclosureAlerts.title(posting("a")))
        assertEquals("Posted by Qilin. Matched your watched group.", DisclosureAlerts.message(posting("a")))
        assertEquals("Posted on a leak site.", DisclosureAlerts.message(RansomwareDisclosure(id = "x")))
        assertEquals("Leak-site hit: An organization", DisclosureAlerts.title(RansomwareDisclosure(id = "x")))
    }
}
