package com.example.intelfeed.data

import com.example.intelfeed.data.model.Campaign
import com.example.intelfeed.data.model.RuleCommitTimeline
import com.example.intelfeed.data.model.RuleVersion
import com.example.intelfeed.ui.entity.HistoryPart
import com.example.intelfeed.data.repository.OffsetPage
import com.example.intelfeed.data.repository.searchCampaignPage
import com.example.intelfeed.ui.IntelFeedUiState
import com.example.intelfeed.ui.WorkbenchTab
import com.example.intelfeed.ui.workbench.WorkbenchQuery
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WorkbenchPagingTest {
    @Test
    fun campaignSearchSkipsUnmatchedPagesAndResumesMidPage() = runTest {
        val campaigns = listOf("One", "Two", "Three", "Tracked A", "Five", "Tracked B", "Tracked C")
            .mapIndexed { index, name -> Campaign(index.toString(), name) }
        val requests = mutableListOf<Int>()
        suspend fun fetch(start: Int): OffsetPage<Campaign> {
            requests.add(start)
            val rows = campaigns.drop(start).take(3)
            val end = start + rows.size
            return OffsetPage(rows, campaigns.size, end < campaigns.size, end)
        }
        val first = searchCampaignPage("trackED", 0, 1, fetch = ::fetch)
        assertEquals(listOf(0, 3), requests)
        assertEquals("Tracked A", first.items.single().name)
        assertEquals(4, first.nextOffset)
        assertTrue(first.hasMore)
        val rest = searchCampaignPage("tracked", first.nextOffset, 3, fetch = ::fetch)
        assertEquals(listOf("Tracked B", "Tracked C"), rest.items.map { it.name })
        assertFalse(rest.hasMore)
        val empty = searchCampaignPage("absent", 0, 2, fetch = ::fetch)
        assertEquals(0, empty.total)
        assertFalse(empty.hasMore)
    }

    @Test
    fun earlyCampaignSearchShowsTheFirstMatchesBeforeReadingTheRest() = runTest {
        val campaigns = listOf("One", "Two", "Three", "Tracked A", "Five", "Six", "Seven", "Eight", "Tracked B", "Ten")
            .mapIndexed { index, name -> Campaign(index.toString(), name) }
        val requests = mutableListOf<Int>()
        suspend fun fetch(start: Int): OffsetPage<Campaign> {
            requests.add(start)
            val rows = campaigns.drop(start).take(3)
            val end = start + rows.size
            return OffsetPage(rows, campaigns.size, end < campaigns.size, end)
        }
        val first = searchCampaignPage("tracked", 0, 30, true, ::fetch)
        assertEquals(listOf("Tracked A"), first.items.map { it.name })
        assertEquals(listOf(0, 3), requests)
        assertTrue(first.hasMore)
        val second = searchCampaignPage("tracked", first.nextOffset, 30, true, ::fetch)
        assertEquals(listOf("Tracked B"), second.items.map { it.name })
        val last = searchCampaignPage("tracked", second.nextOffset, 30, true, ::fetch)
        assertTrue(last.items.isEmpty())
        assertFalse(last.hasMore)
        assertEquals(listOf(0, 3, 6, 9), requests)
    }

    @Test
    fun oneFailedHistoryHalfCanBeRetriedWithoutTheOther() {
        val versions = HistoryPart<List<RuleVersion>>(loading = true).loaded(Result.success(emptyList()))
        val commits = HistoryPart<RuleCommitTimeline>(loading = true).loaded(Result.failure(java.io.IOException("offline")))
        assertFalse(versions.needsLoad)
        assertTrue(commits.needsLoad)
        assertFalse(commits.error.isNullOrBlank())
    }

    @Test
    fun sectionChangesKeepEachSearchAndFilterSetIndependent() {
        val cves = WorkbenchQuery("router", mapOf("kev_only" to "true"))
        val rules = WorkbenchQuery("dns", mapOf("rule_type" to "sigma"))
        val state = IntelFeedUiState(selectedWorkbenchTab = WorkbenchTab.CVES,
            workbenchQueries = mapOf(WorkbenchTab.CVES to cves, WorkbenchTab.RULES to rules))
        assertEquals(cves, state.workbenchQuery)
        assertEquals(rules, state.copy(selectedWorkbenchTab = WorkbenchTab.RULES).workbenchQuery)
        assertEquals(WorkbenchQuery(), state.copy(selectedWorkbenchTab = WorkbenchTab.CAMPAIGNS).workbenchQuery)
    }
}
