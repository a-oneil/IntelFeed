package com.example.intelfeed.ui

import com.example.intelfeed.data.model.BoardThreat
import com.example.intelfeed.ui.workbench.threatStatesShown
import com.example.intelfeed.ui.workbench.threatsInState
import org.junit.Assert.assertEquals
import org.junit.Test

/** The threat board's Open / Tracked / Handled switch (WorkbenchDirectory.kt). */
class ThreatBoardFilterTest {
    private fun threat(label: String, state: String) = BoardThreat("threat_actor", label.lowercase(), label, state = state)

    private val board = listOf(
        threat("Qilin", "open"),
        threat("Akira", "tracked"),
        threat("Play", "handled"),
        threat("LockBit", "muted"),
        threat("ShinyHunters", "open")
    )

    @Test
    fun openIsTheDefaultAndShowsOnlyOpenThreats() {
        assertEquals(listOf("Qilin", "ShinyHunters"), threatsInState(board, null).map { it.label })
        assertEquals(listOf("Qilin", "ShinyHunters"), threatsInState(board, "open").map { it.label })
    }

    @Test
    fun trackedShowsOnlyTrackedThreats() {
        assertEquals(listOf("Akira"), threatsInState(board, "tracked").map { it.label })
    }

    @Test
    fun handledAlsoListsDismissedThreatsSoTheyCanBeReopened() {
        assertEquals(listOf("Play", "LockBit"), threatsInState(board, "handled").map { it.label })
    }

    @Test
    fun onlyHandledAsksTheServerForHandledAndDismissedRows() {
        // fetchWorkbenchPage sends include_handled when the shown states include handled or muted.
        fun asksForHandled(state: String?) = threatStatesShown(state).any { it == "handled" || it == "muted" }
        assertEquals(false, asksForHandled(null))
        assertEquals(false, asksForHandled("open"))
        assertEquals(false, asksForHandled("tracked"))
        assertEquals(true, asksForHandled("handled"))
    }
}
