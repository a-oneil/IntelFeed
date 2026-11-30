package com.example.intelfeed.workbench

import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.intelfeed.data.local.AuthPreferences
import com.example.intelfeed.data.local.UserPreferences
import com.example.intelfeed.data.repository.IntelFeedRepository
import com.example.intelfeed.ui.AppTab
import com.example.intelfeed.ui.IntelFeedViewModel
import com.example.intelfeed.ui.UiMessenger
import com.example.intelfeed.ui.screens.WorkbenchScreen
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class WorkbenchFiltersTest {
    @get:Rule val compose = createComposeRule()
    private val server = MockWebServer()

    @After fun stopServer() = server.shutdown()

    private fun waitFor(text: String) {
        compose.waitUntil(10_000) { compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty() }
    }

    private fun tab(label: String) = compose.onNode(
        hasText(label) and SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab)
    )

    private fun showWorkbench(loadProfile: Boolean = false) {
        server.start()
        val testContext = InstrumentationRegistry.getInstrumentation().context
        val auth = AuthPreferences(testContext)
        runBlocking { auth.setServerUrl(server.url("/").toString()) }
        val repository = IntelFeedRepository(auth)

        compose.setContent {
            val vm = viewModel { IntelFeedViewModel(repository, UserPreferences(testContext), UiMessenger(), SavedStateHandle()) }
            val state by vm.uiState.collectAsStateWithLifecycle()
            LaunchedEffect(state.sessionChecked) {
                if (state.sessionChecked) {
                    if (loadProfile) repository.loadCurrentUser().getOrThrow()
                    vm.setAppTab(AppTab.WORKBENCH)
                }
            }
            MaterialTheme { WorkbenchScreen(state, vm) }
        }
    }

    private fun waitForFilteredResult(shown: String, hidden: String) {
        compose.waitUntil(10_000) {
            compose.onAllNodesWithText(shown).fetchSemanticsNodes().isNotEmpty() &&
                compose.onAllNodesWithText(hidden).fetchSemanticsNodes().isEmpty()
        }
    }

    @Test fun formatFilterChangesServerResultsSurvivesNavigationAndClears() {
        val sigma = """{"id":"s1","title":"Sigma rule","rule_type":"sigma"}"""
        val spl = """{"id":"s2","title":"Splunk rule","rule_type":"splunk_spl"}"""
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val url = requireNotNull(request.requestUrl)
                val body = when (url.encodedPath) {
                    "/api/threat-actors" -> """{"items":[],"total":0}"""
                    "/api/detection-rules" -> when (url.queryParameter("rule_type")) {
                        null -> """{"items":[$sigma,$spl],"total":2}"""
                        "splunk_spl" -> """{"items":[$spl],"total":1}"""
                        else -> """{"items":[],"total":0}"""
                    }
                    else -> return MockResponse().setResponseCode(404)
                }
                return MockResponse().setHeader("Content-Type", "application/json").setBody(body)
            }
        }
        showWorkbench()
        waitFor("No results")
        tab("Threat actors").assertIsSelected()
        tab("Review queue").assertDoesNotExist()
        tab("Detection rules").performScrollTo().performClick()
        waitFor("Sigma rule")
        compose.onNodeWithText("Filters").performClick()
        compose.onNodeWithText("Format · Any").performClick()
        compose.onNodeWithText("Splunk SPL").performClick()
        compose.onNodeWithText("Apply filters").performClick()
        waitForFilteredResult("Splunk rule", "Sigma rule")

        tab("Threat actors").performScrollTo().performClick()
        waitFor("No results")
        compose.onNodeWithText("All tabs").performClick()
        compose.onNodeWithText("Find a tab").performTextInput("dEtEcT")
        compose.onNode(hasText("Detection rules") and SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.RadioButton)).performClick()
        tab("Detection rules").assertIsSelected().assertIsDisplayed()
        waitFor("Splunk rule")
        compose.onNodeWithText("Format · Splunk SPL").assertIsDisplayed()
        compose.onNodeWithText("Sigma rule").assertDoesNotExist()
        compose.onNodeWithContentDescription("Remove Format filter").performClick()
        waitFor("Sigma rule")
        compose.onNodeWithText("Filters").assertIsDisplayed()
    }

    @Test fun everyOriginalAndNewTabOpensFromTheScrollableStrip() {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.requestUrl?.encodedPath) {
                "/api/auth/me" -> MockResponse().setBody("""{"username":"reviewer","role":"admin"}""")
                else -> MockResponse().setResponseCode(404)
            }
        }
        showWorkbench(loadProfile = true)
        waitFor("Review queue")
        tab("Threat actors").assertIsSelected().assertIsDisplayed()
        val labels = listOf(
            "Threat actors", "Malware", "Vulnerabilities", "Techniques", "ATT&CK matrix", "Ransomware",
            "Weaknesses", "Observables", "Tools", "Vendors", "Products", "Countries", "Detection rules",
            "Campaigns", "Mitigations", "Watchlist", "Threat board", "Reports", "Telemetry notes",
            "Review queue", "Entities to review", "Unreviewed relationships", "Review history"
        )
        val tabsInOrder = compose.onAllNodes(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab))
            .fetchSemanticsNodes().map { it.config[SemanticsProperties.Text].single().text }
        assertEquals(labels, tabsInOrder)
        for (label in labels) {
            tab(label).performScrollTo().assertIsDisplayed().performClick().assertIsSelected()
        }
    }

    @Test fun tabFinderHidesAdminTabsAndIncludesTheRequirementsShortcut() {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest) = MockResponse().setResponseCode(404)
        }
        showWorkbench()
        compose.onNodeWithText("All tabs").performClick()
        val search = compose.onNodeWithText("Find a tab")
        search.performTextInput("review")
        compose.onNodeWithText("No matching tabs").assertIsDisplayed()
        search.performTextReplacement("require")
        compose.onNodeWithText("Requirements").assertIsDisplayed()
    }

    @Test fun instanceEnrichmentFilterNarrowsTheActorDirectory() {
        val east = """{"id":"east","name":"Eastern group"}"""
        val west = """{"id":"west","name":"Western group"}"""
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val url = requireNotNull(request.requestUrl)
                val body = when (url.encodedPath) {
                    "/api/entities/threat_actor/context-columns" ->
                        """[{"id":"ctx:catalog:region","label":"Region","source_label":"Catalog"}]"""
                    "/api/threat-actors" -> when (url.queryParameter("ctx:catalog:region")) {
                        "West" -> """{"items":[$west],"total":1}"""
                        null -> """{"items":[$east,$west],"total":2}"""
                        else -> """{"items":[],"total":0}"""
                    }
                    else -> return MockResponse().setResponseCode(404)
                }
                return MockResponse().setHeader("Content-Type", "application/json").setBody(body)
            }
        }
        showWorkbench()
        waitFor("Eastern group")
        compose.onNodeWithText("Filters").performClick()
        waitFor("Catalog · Region")
        compose.onNodeWithText("Catalog · Region").performTextInput("West")
        compose.onNodeWithText("Apply filters").performClick()
        waitForFilteredResult("Western group", "Eastern group")
        compose.onNodeWithContentDescription("Remove Catalog · Region filter").performClick()
        waitFor("Eastern group")
    }
}
