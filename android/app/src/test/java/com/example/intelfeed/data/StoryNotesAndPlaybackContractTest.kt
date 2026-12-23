package com.example.intelfeed.data

import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import com.example.intelfeed.data.local.AuthPreferences
import com.example.intelfeed.data.local.TokenCipher
import com.example.intelfeed.data.model.EntryNote
import com.example.intelfeed.data.model.UserProfile
import com.example.intelfeed.data.model.canEdit
import com.example.intelfeed.data.model.noteTitle
import com.example.intelfeed.data.network.ApiClient
import com.example.intelfeed.data.repository.IntelFeedRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.runTest
import okhttp3.Request
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Tags and notes on a story, and saved playback positions (shapes from backend/app/api/tags.py, notes.py and playback.py). */
class StoryNotesAndPlaybackContractTest {
    @get:Rule val temp = TemporaryFolder()
    private lateinit var scope: CoroutineScope
    private lateinit var auth: AuthPreferences
    private lateinit var server: MockWebServer
    private lateinit var repository: IntelFeedRepository

    @Before fun setUp() = runTest {
        scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        auth = AuthPreferences(PreferenceDataStoreFactory.create(scope = scope) { temp.root.resolve("auth.preferences_pb") }, TokenCipher { null })
        server = MockWebServer().also { it.start() }
        auth.setServerUrl(server.url("/").toString())
        auth.saveAuthTokens("secret", null, "user")
        repository = IntelFeedRepository(auth)
    }

    @After fun tearDown() {
        server.shutdown()
        scope.cancel()
    }

    private fun answer(body: String, code: Int = 200) =
        server.enqueue(MockResponse().setResponseCode(code).setBody(body).setHeader("Content-Type", "application/json"))

    @Test fun storyNotesKeepTheirTwoGroupsPinnedFirst() = runTest {
        answer("""{"story":[{"id":"a","updated_at":"2026-12-22T00:00:00Z"},{"id":"b","is_pinned":true,"updated_at":"2026-12-01T00:00:00Z"}],
                   "articles":[{"id":"c","entry_id":"e1","entry_title":"An article"}]}""")
        val notes = repository.getThreadNotes("t1").getOrThrow()
        assertEquals("/api/notes/thread/t1", server.takeRequest().path)
        assertEquals(listOf("b", "a"), notes.story.map { it.id })
        assertEquals("An article", notes.articles.single().entryTitle)
    }

    @Test fun aStoryNoteAndTagGoToTheStory() = runTest {
        answer("""{"id":"n","thread_id":"t1"}""", 201)
        repository.createThreadNote("t1", "Title", "Body", pinned = false).getOrThrow()
        server.takeRequest().let { assertEquals("POST /api/notes/thread/t1", "${it.method} ${it.path}") }
        answer("""{"added":1}""")
        repository.addThreadTag("t1", "g1").getOrThrow()
        server.takeRequest().let {
            assertEquals("POST /api/tags/threads/t1", "${it.method} ${it.path}")
            assertEquals("""{"tag_ids":["g1"]}""", it.body.readUtf8())
        }
        answer("", 204)
        repository.removeThreadTag("t1", "g1").getOrThrow()
        server.takeRequest().let { assertEquals("DELETE /api/tags/threads/t1/g1", "${it.method} ${it.path}") }
    }

    @Test fun playbackResumesWhereItWasLeftUnlessFinished() = runTest {
        answer("null")
        assertEquals(0, repository.getPlaybackPosition("m1").getOrThrow())
        answer("""{"position_seconds":95,"is_completed":false}""")
        assertEquals(95, repository.getPlaybackPosition("m1").getOrThrow())
        answer("""{"position_seconds":1800,"is_completed":true}""")
        assertEquals(0, repository.getPlaybackPosition("m1").getOrThrow())
    }

    @Test fun onlyTheServersTelegramFilesGetTheToken() = runTest {
        val media = ApiClient(auth).mediaHttpClient()
        fun tokenFor(path: String): String? {
            server.enqueue(MockResponse().setBody("x"))
            media.newCall(Request.Builder().url(server.url(path)).build()).execute().close()
            return server.takeRequest().getHeader("Authorization")
        }
        assertEquals("Bearer secret", tokenFor("/api/telegram-media/-100/5.mp4"))
        assertNull(tokenFor("/api/entries"))
        assertNull(tokenFor("/api/telegram-media/../entries"))
        auth.setServerUrl("https://other.example")
        assertNull(tokenFor("/api/telegram-media/-100/5.mp4"))
    }

    @Test fun onlyTheAuthorOrAnAdminMayEditANote() {
        val note = EntryNote(id = "n", createdBy = "u1")
        assertTrue(UserProfile(id = "u1", username = "a", role = "user").canEdit(note))
        assertFalse(UserProfile(id = "u2", username = "b", role = "user").canEdit(note))
        assertTrue(UserProfile(id = "u2", username = "b", role = "admin").canEdit(note))
        assertFalse(null.canEdit(note))
    }

    @Test fun anUntitledNoteTakesItsFirstLine() {
        assertEquals("First line", noteTitle(" ", "First line\nSecond"))
        assertEquals("Given", noteTitle("Given", "Body"))
    }
}
