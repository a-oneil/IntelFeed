package com.example.intelfeed.ui.thread

import com.example.intelfeed.data.model.ThreadMember
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CoverageRowsTest {

    private fun m(id: String, source: String, at: String, score: Double? = null, dupOf: String? = null, read: Boolean = false, role: String = "beat") =
        ThreadMember(entryId = id, title = id, source = source, publishedAt = at, priorityScore = score, duplicateOfEntryId = dupOf, isRead = read, role = role)

    private val members = listOf(
        m("a", "bleepingcomputer.com", "2026-12-10T10:00:00Z", score = 8.0),
        m("b", "securityweek.com", "2026-12-12T10:00:00Z", score = 9.5),
        m("c", "bleepingcomputer.com", "2026-12-13T10:00:00Z"),
        // A re-report of "a", newer than everything: it still sits under "a".
        m("e", "syndicator.net", "2026-12-14T10:00:00Z", dupOf = "a", role = "echo")
    )

    private fun ids(rows: List<CoverageRow>) = rows.map {
        when (it) {
            is CoverageRow.Outlet -> "[${it.name}:${it.count}]"
            is CoverageRow.Article -> (if (it.nested) ">" else "") + it.member.entryId
        }
    }

    @Test
    fun newestPutsReReportsUnderTheirOriginal() {
        assertEquals(listOf("c", "b", "a", ">e"), ids(coverageRows(members, CoverageSort.NEWEST)))
    }

    @Test
    fun strongestRanksByScoreWithUnscoredLast() {
        assertEquals(listOf("b", "a", ">e", "c"), ids(coverageRows(members, CoverageSort.STRONGEST)))
    }

    @Test
    fun byOutletGroupsWithTheBiggestOutletFirst() {
        assertEquals(
            listOf("[bleepingcomputer.com:2]", "c", "a", ">e", "[securityweek.com:1]", "b"),
            ids(coverageRows(members, CoverageSort.BY_OUTLET))
        )
    }

    @Test
    fun aReReportOfAnArticleOutsideTheStoryStandsAlone() {
        val rows = coverageRows(listOf(m("x", "s", "2026-12-01T00:00:00Z", dupOf = "missing")), CoverageSort.NEWEST)
        assertEquals(listOf("x"), ids(rows))
    }

    @Test
    fun newForYouIsUnreadOriginalsStrongestFirst() {
        val list = members + m("r", "x", "2026-12-14T00:00:00Z", score = 9.9, read = true)
        assertEquals(listOf("b", "a", "c"), newForYou(list).map { it.entryId })
        assertTrue(newForYou(list.map { it.copy(isRead = true) }).isEmpty())
    }
}
