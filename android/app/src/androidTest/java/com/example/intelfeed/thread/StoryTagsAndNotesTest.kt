package com.example.intelfeed.thread

import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.example.intelfeed.FakeServer
import com.example.intelfeed.screenshot
import com.example.intelfeed.theme.IntelFeedTheme
import com.example.intelfeed.ui.screens.ThreadScreen
import com.example.intelfeed.ui.thread.ThreadViewModel
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class StoryTagsAndNotesTest {
    @get:Rule val compose = createComposeRule()

    private val server = FakeServer { request ->
        when ("${request.method} ${request.path}") {
            "GET /api/threads/a-story" -> FakeServer.json("""{"id":"t1","slug":"a-story","title":"A story","entry_count":2}""")
            "GET /api/tags/threads/t1" -> FakeServer.json("""[{"id":"g1","name":"apt"}]""")
            "GET /api/tags" -> FakeServer.json("""[{"id":"g1","name":"apt"},{"id":"g2","name":"cloud"}]""")
            "POST /api/tags/threads/t1" -> FakeServer.json("""{"added":1}""")
            "GET /api/notes/thread/t1" -> FakeServer.json(
                """{"story":[],"articles":[{"id":"n2","entry_id":"e1","entry_title":"First report","title":"Seen here","content_markdown":"On the article"}]}"""
            )
            "POST /api/notes/thread/t1" -> FakeServer.json("""{"id":"n1","title":"Check the loader","content_markdown":"Check the loader"}""", 201)
            else -> FakeServer.json("{}")
        }
    }

    @After fun tearDown() = server.stop()

    private fun waitFor(text: String) = compose.waitUntil(10_000) { compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty() }

    @Test fun tagsAndNotesOnAStory() {
        val vm = ThreadViewModel("a-story", server.app.repository, server.app.messenger)
        var searched: String? = null
        compose.setContent {
            IntelFeedTheme { ThreadScreen(vm, null, onBack = {}, onOpenEntry = { _, _ -> }, onOpenEntity = { _, _, _ -> }, onOpenThread = { _, _ -> }, onSearchTag = { searched = it }) }
        }
        waitFor("#apt")
        compose.onNodeWithText("#apt").performClick()
        assertEquals("apt", searched)

        compose.onNodeWithText("Edit tags").performClick()
        waitFor("#cloud")
        compose.onNodeWithText("#cloud").performClick()
        compose.waitUntil(5_000) { server.called("POST /api/tags/threads/t1").isNotEmpty() }
        assertEquals("""{"tag_ids":["g2"]}""", server.called("POST /api/tags/threads/t1").single().body)
        androidx.test.espresso.Espresso.pressBack()
        compose.waitUntil(5_000) { compose.onAllNodesWithText("Find or create a tag").fetchSemanticsNodes().isEmpty() }

        compose.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("Add note"))
        compose.onNodeWithText("Add note").performClick()
        waitFor("New note")
        compose.onNodeWithText("Note").performTextInput("Check the loader")
        compose.onNodeWithText("Save").performClick()
        waitFor("Notes (2)")
        compose.onNodeWithText("On: First report").assertExists()
        compose.waitForIdle()
        compose.screenshot("story-notes")
    }
}
