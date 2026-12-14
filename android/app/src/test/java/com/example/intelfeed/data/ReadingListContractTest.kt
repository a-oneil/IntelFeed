package com.example.intelfeed.data

import com.example.intelfeed.data.model.MarkAllReadRequest
import com.example.intelfeed.data.model.MarkReadUndoRequest
import com.example.intelfeed.data.model.UserProfile
import com.example.intelfeed.data.model.UserSettingsPatch
import com.example.intelfeed.data.network.ApiJson
import com.example.intelfeed.data.network.IntelFeedApi
import com.example.intelfeed.data.repository.toEntryItem
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import retrofit2.Retrofit
import retrofit2.converter.kotlinx.serialization.asConverterFactory

/** The main list (GET /api/entries/reading-list), the reader's priority floor, and mark-all-read with its undo, as the web sends them. */
class ReadingListContractTest {

    private lateinit var server: MockWebServer
    private lateinit var api: IntelFeedApi

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
        api = Retrofit.Builder()
            .baseUrl(server.url("/"))
            .addConverterFactory(ApiJson.json.asConverterFactory("application/json".toMediaType()))
            .build()
            .create(IntelFeedApi::class.java)
    }

    @After
    fun tearDown() = server.shutdown()

    private fun ok(body: String) = server.enqueue(MockResponse().setBody(body).setHeader("Content-Type", "application/json"))

    @Test
    fun readingListSendsSortUnreadOnlyZoneAndFloor() = runTest {
        ok("""{"items": [], "has_more": false}""")
        api.getReadingList(sort = "priority", unreadOnly = true, limit = 30, cursor = "abc", tz = "America/New_York", priorityFloor = 7.5)
        val url = server.takeRequest().requestUrl!!
        assertEquals("/api/entries/reading-list", url.encodedPath)
        assertEquals("priority", url.queryParameter("sort"))
        assertEquals("true", url.queryParameter("unread_only"))
        assertEquals("abc", url.queryParameter("cursor"))
        assertEquals("America/New_York", url.queryParameter("tz"))
        assertEquals("7.5", url.queryParameter("priority_floor"))
    }

    @Test
    fun readingListLeavesOutAnUnsetFloor() = runTest {
        ok("""{"items": [], "has_more": false}""")
        api.getReadingList(sort = "newest")
        val url = server.takeRequest().requestUrl!!
        assertNull(url.queryParameter("priority_floor"))
        assertNull(url.queryParameter("cursor"))
        assertEquals("false", url.queryParameter("unread_only"))
    }

    @Test
    fun rowsBecomeArticlesAndStoriesWithTheirSection() = runTest {
        // The shape of ReadingListResponse (backend/app/schemas/priority_queue.py) under sort=priority.
        ok(
            """{"items": [
                {"kind": "thread", "section": "ranked", "score": 9.4,
                 "thread": {"id": "t1", "slug": "vite-rce", "title": "Vite RCE", "unread_count": 2, "entry_count": 3, "last_seen": "2026-12-14T10:00:00Z"},
                 "absorbed_entry_ids": ["e9"]},
                {"kind": "entry", "section": "ranked", "score": 8.1, "entry": {"id": "e1", "title": "Ranked article", "priority_score": 8.1}},
                {"kind": "entry", "section": "rest", "score": null, "entry": {"id": "e2", "title": "Lower article", "is_read": true}}
               ],
               "next_cursor": "n1", "has_more": true, "radar_threshold": 7.0,
               "days": [{"day": "2026-12-14", "ranked": 2, "lower": 1, "total": 3}]}"""
        )
        val page = api.getReadingList(sort = "priority")
        val rows = page.items.mapNotNull { it.toEntryItem() }
        assertEquals(listOf("thread:vite-rce", "e1", "e2"), rows.map { it.id })
        assertTrue(rows[0].isThread)
        assertEquals(9.4, rows[0].priorityScore!!, 0.0)
        assertFalse(rows[0].isRead)
        assertEquals(listOf("ranked", "ranked", "rest"), rows.map { it.listSection })
        // A rest row keeps the article's own (absent) score rather than inventing one.
        assertNull(rows[2].priorityScore)
        assertEquals("n1", page.nextCursor)
        assertTrue(page.hasMore)
    }

    @Test
    fun aStoryWithNothingUnreadIsRead() {
        val row = ApiJson.json.decodeFromString(
            com.example.intelfeed.data.model.ReadingListRow.serializer(),
            """{"kind": "thread", "thread": {"slug": "old", "unread_count": 0}}"""
        )
        assertTrue(row.toEntryItem()!!.isRead)
    }

    @Test
    fun markAllReadScopesToTheSavedViewAndReturnsUndo() = runTest {
        ok("""{"marked": 12, "undo_token": "tok-1"}""")
        val result = api.markAllRead(MarkAllReadRequest(isStarred = true))
        val body = ApiJson.json.parseToJsonElement(server.takeRequest().body.readUtf8()).jsonObject
        assertEquals("true", body["is_starred"]!!.jsonPrimitive.content)
        assertFalse("is_bookmarked" in body || "watched" in body || "radar_only" in body)
        assertEquals(12, result.marked)
        assertEquals("tok-1", result.undoToken)
    }

    @Test
    fun nothingMarkedHasNoUndo() = runTest {
        ok("""{"marked": 0}""")
        val result = api.markAllRead(MarkAllReadRequest())
        assertEquals(0, result.marked)
        assertNull(result.undoToken)
    }

    @Test
    fun undoSendsTheToken() = runTest {
        server.enqueue(MockResponse().setBody("3").setHeader("Content-Type", "application/json"))
        api.undoMarkAllRead(MarkReadUndoRequest("tok-1"))
        val request = server.takeRequest()
        assertEquals("/api/entries/mark-all-read/undo", request.path)
        assertEquals("tok-1", ApiJson.json.parseToJsonElement(request.body.readUtf8()).jsonObject["undo_token"]!!.jsonPrimitive.content)
    }

    @Test
    fun priorityFloorIsPatchedIntoSettingsAndNullMeansAuto() = runTest {
        ok("""{"id": "u1", "username": "a", "settings": {"priority_floor": null, "default_view": "unread"}}""")
        val profile = api.patchUserSettings(UserSettingsPatch(JsonObject(mapOf("priority_floor" to JsonNull))))
        val request = server.takeRequest()
        assertEquals("PATCH", request.method)
        assertEquals("/api/auth/me/settings", request.path)
        val sent = ApiJson.json.parseToJsonElement(request.body.readUtf8()).jsonObject["settings"]!!.jsonObject
        assertEquals(JsonNull, sent["priority_floor"])
        assertNull(profile.priorityFloor)
    }

    @Test
    fun priorityFloorReadsFromTheProfile() {
        fun floorOf(value: kotlinx.serialization.json.JsonElement?) =
            UserProfile(settings = value?.let { JsonObject(mapOf("priority_floor" to it)) }).priorityFloor
        assertEquals(8.5, floorOf(JsonPrimitive(8.5))!!, 0.0)
        assertNull(floorOf(JsonNull))
        assertNull(floorOf(null))
        // Out of range or junk follows the server's threshold, like the web's readingPrefs().
        assertNull(floorOf(JsonPrimitive(42)))
        assertNull(floorOf(JsonPrimitive("high")))
    }

    @Test
    fun articleDetailSendsTheFloor() = runTest {
        ok("""{"id": "e1", "title": "t"}""")
        api.getEntryDetail("e1", priorityFloor = 6.0)
        assertEquals("6.0", server.takeRequest().requestUrl!!.queryParameter("priority_floor"))
    }
}
