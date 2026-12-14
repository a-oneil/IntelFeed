package com.example.intelfeed.data

import com.example.intelfeed.ui.WorkbenchTab
import com.example.intelfeed.ui.workbench.WorkbenchQuery
import com.example.intelfeed.ui.workbench.filterFields
import com.example.intelfeed.data.model.BulkActionRequest
import com.example.intelfeed.data.model.CreateEntityNoteRequest
import com.example.intelfeed.data.model.NoteRequest
import com.example.intelfeed.data.model.RadarFeedbackRequest
import com.example.intelfeed.data.model.TagIdsRequest
import com.example.intelfeed.data.model.UnifiedSearchRequest
import com.example.intelfeed.data.model.WatchlistRequest
import com.example.intelfeed.data.network.ApiJson
import com.example.intelfeed.data.network.IntelFeedApi
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import retrofit2.Retrofit
import retrofit2.converter.kotlinx.serialization.asConverterFactory

/** Checks the requests the app sends (method, path, JSON body) against the shapes the web client sends, which were read from the live web bundle on 2026-09-22. Write endpoints were not exercised against the live server, so these tests are the main guard on their contract. */
class ApiContractTest {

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

    private fun ok(body: String = "{}") = server.enqueue(MockResponse().setBody(body).setHeader("Content-Type", "application/json"))

    private fun bodyOf(request: okhttp3.mockwebserver.RecordedRequest) =
        ApiJson.json.parseToJsonElement(request.body.readUtf8()).jsonObject

    @Test
    fun createNotePostsTitleAndMarkdownToEntryRoute() = runTest {
        ok("""{ "id": "n1", "title": "t", "content_markdown": "body" }""")
        val note = api.createEntryNote("e1", NoteRequest(title = "t", contentMarkdown = "body", isPinned = true))
        val req = server.takeRequest()
        assertEquals("POST", req.method)
        assertEquals("/api/notes/entry/e1", req.path)
        val body = bodyOf(req)
        assertEquals("t", body["title"]!!.jsonPrimitive.content)
        assertEquals("body", body["content_markdown"]!!.jsonPrimitive.content)
        assertEquals("true", body["is_pinned"]!!.jsonPrimitive.content)
        assertEquals("n1", note.id)
    }

    @Test
    fun updateNoteUsesPut() = runTest {
        ok("""{ "id": "n1" }""")
        api.updateNote("n1", NoteRequest("t", "b", false))
        val req = server.takeRequest()
        assertEquals("PUT", req.method)
        assertEquals("/api/notes/n1", req.path)
    }

    @Test
    fun addTagSendsTagIds() = runTest {
        ok()
        api.addEntryTags("e1", TagIdsRequest(listOf("t1")))
        val req = server.takeRequest()
        assertEquals("/api/tags/entries/e1", req.path)
        assertEquals("t1", bodyOf(req)["tag_ids"].toString().trim('[', ']', '"'))
    }

    @Test
    fun removeTagUsesDeleteWithBothIds() = runTest {
        server.enqueue(MockResponse().setResponseCode(204))
        api.removeEntryTag("e1", "t1")
        val req = server.takeRequest()
        assertEquals("DELETE", req.method)
        assertEquals("/api/tags/entries/e1/t1", req.path)
    }

    @Test
    fun deleteTagUsesDeleteWithPath() = runTest {
        server.enqueue(MockResponse().setResponseCode(204))
        api.deleteTag("t1")
        val req = server.takeRequest()
        assertEquals("DELETE", req.method)
        assertEquals("/api/tags/t1", req.path)
    }

    @Test
    fun watchAndUnwatch() = runTest {
        ok("{}")
        api.setWatchlistEntry(WatchlistRequest("threat_actor", "a1", "watch"))
        val put = server.takeRequest()
        assertEquals("PUT", put.method)
        assertEquals("/api/intelligence/watchlist", put.path)
        val body = bodyOf(put)
        assertEquals("threat_actor", body["entity_type"]!!.jsonPrimitive.content)
        assertEquals("a1", body["entity_id"]!!.jsonPrimitive.content)
        assertEquals("watch", body["mode"]!!.jsonPrimitive.content)

        server.enqueue(MockResponse().setResponseCode(204))
        api.removeWatchlistEntry("threat_actor", "a1")
        val del = server.takeRequest()
        assertEquals("DELETE", del.method)
        assertEquals("/api/intelligence/watchlist/threat_actor/a1", del.path)
    }

    @Test
    fun radarFeedback() = runTest {
        ok()
        api.sendRadarFeedback(RadarFeedbackRequest("e1", -1))
        val req = server.takeRequest()
        assertEquals("PUT", req.method)
        assertEquals("/api/engine/radar-feedback", req.path)
        assertEquals("-1", bodyOf(req)["verdict"]!!.jsonPrimitive.content)
    }

    @Test
    fun bulkActionBody() = runTest {
        ok("""{ "updated": 2 }""")
        api.bulkAction(BulkActionRequest(listOf("a", "b"), "read"))
        val body = bodyOf(server.takeRequest())
        assertEquals("read", body["action"]!!.jsonPrimitive.content)
        assertTrue(body["entry_ids"].toString().contains("\"b\""))
    }

    @Test
    fun entityNoteBody() = runTest {
        ok("""{ "id": "n", "content": "c", "user_id": "u1" }""")
        val note = api.createEntityNote(CreateEntityNoteRequest("cve", "c1", null, "c"))
        // The author comes back as user_id; the app's edit/delete check reads it.
        assertEquals("u1", note.createdBy)
        val body = bodyOf(server.takeRequest())
        assertEquals("cve", body["entity_type"]!!.jsonPrimitive.content)
        assertEquals("c", body["content"]!!.jsonPrimitive.content)
    }

    @Test
    fun ttpDetailIsLookedUpByTechniqueId() = runTest {
        ok("""{ "id": "x", "technique_id": "T1190" }""")
        api.getTtpByTechnique("T1190")
        assertEquals("/api/ttps/by-technique/T1190", server.takeRequest().path)
    }

    @Test
    fun dailySummaryCanBeNull() = runTest {
        ok("null")
        val element = api.getDailySummary("2026-09-21")
        assertEquals(JsonNull, element)
        // dedup=true like the web client, which sends its list filters (incl. dedup) with the briefing.
        assertEquals("/api/entries/daily-summary?day_key=2026-09-21&dedup=true", server.takeRequest().path)
    }

    @Test
    fun unifiedSearchBody() = runTest {
        ok("""{ "entries": { "hits": [], "estimatedTotalHits": 0 }, "entities": { "items": [], "counts": {} } }""")
        api.searchUnified(UnifiedSearchRequest(q = "threat_actor:\"Qilin\"", limit = 20, offset = 40))
        val body = bodyOf(server.takeRequest())
        assertEquals("threat_actor:\"Qilin\"", body["q"]!!.jsonPrimitive.content)
        assertEquals("40", body["offset"]!!.jsonPrimitive.content)
    }

    @Test
    fun feedsRequestAllFeeds() = runTest {
        ok("""{ "items": [], "total": 0 }""")
        api.getFeeds()
        assertTrue(server.takeRequest().path!!.contains("limit=1000"))
    }

    @Test
    fun cveFiltersApplyToFirstAndLaterPagesAndCanBeCleared() = runTest {
        val fields = WorkbenchTab.CVES.filterFields()
        val values = fields.associate { it.key to it.options.first().value }
        val query = WorkbenchQuery("router", values)
        for (offset in listOf(0, 30)) {
            ok("""{"items":[],"total":43}""")
            api.getCves(search = query.search, offset = offset, filters = query.parameters())
            val url = server.takeRequest().requestUrl!!
            assertEquals("/api/cves", url.encodedPath)
            assertEquals("CRITICAL", url.queryParameter("severity"))
            assertEquals("true", url.queryParameter("kev_only"))
            assertEquals("risk_tier", url.queryParameter("sort_by"))
            assertEquals("desc", url.queryParameter("sort_order"))
            assertEquals("router", url.queryParameter("search"))
            assertEquals(offset.toString(), url.queryParameter("offset"))
            assertEquals(null, url.queryParameter("sort"))
        }
        ok("""{"items":[]}""")
        api.getCves(filters = WorkbenchQuery().parameters())
        assertEquals(setOf("limit", "offset"), server.takeRequest().requestUrl!!.queryParameterNames)
    }

    @Test
    fun enrichmentFilterUsesTheServerColumnIdAlongsideActorSort() = runTest {
        ok("""[{"id":"ctx:catalog:region","source_label":"Catalog","label":"Region"}]""")
        val column = api.getContextColumns("threat_actor").single()
        assertEquals("/api/entities/threat_actor/context-columns", server.takeRequest().path)
        val params = WorkbenchQuery(filters = mapOf(column.id to "North America", "sort" to "name:asc")).parameters()
        ok("""{"items":[],"total":0}""")
        api.getThreatActors(filters = params)
        val url = server.takeRequest().requestUrl!!
        assertEquals("North America", url.queryParameter("ctx:catalog:region"))
        assertEquals("name", url.queryParameter("sort_by"))
        assertEquals("asc", url.queryParameter("sort_order"))
    }

    @Test
    fun ruleHistoryReadsLocalAndUpstreamVersions() = runTest {
        ok("""[{"id":"v2","version_number":2,"rule_content":"updated rule","created_at":"2026-11-30"}]""")
        assertEquals("updated rule", api.getRuleVersions("r1").single().content)
        assertEquals("/api/detection-rules/r1/versions", server.takeRequest().path)
        ok("""{"repo":"detections","commits":[{"short_sha":"1234abcd","message":"Update coverage"}]}""")
        assertEquals("1234abcd", api.getRuleCommits("r1").commits.single().shortSha)
        assertEquals("/api/detection-rules/r1/commits", server.takeRequest().path)
    }

    @Test
    fun filteredReportOptionsAndPublicLinkLifecycle() = runTest {
        ok("""{"templates":[{"type":"team_custom","name":"Team brief","sections":[]}]}""")
        assertEquals("team_custom", api.getReportTemplates().templates.single().type)
        assertEquals("/api/intel-reports/templates", server.takeRequest().path)
        ok("null")
        assertEquals(JsonNull, api.getReportShare("r1"))
        assertEquals("GET", server.takeRequest().method)
        ok("""{"token":"share-token","url":"/shared/report/share-token"}""")
        assertEquals("share-token", api.shareReport("r1").token)
        assertEquals("POST", server.takeRequest().method)
        ok()
        assertTrue(api.revokeReportShare("r1").isSuccessful)
        val request = server.takeRequest()
        assertEquals("DELETE", request.method)
        assertEquals("/api/intel-reports/r1/share", request.path)
    }

    @Test
    fun combinedThreatBoardKeepsFoldedCveIdsAndUsesTheVisibleWindowForDecisions() = runTest {
        val threat = """{"entity_type":"threat_actor","entity_key":"actor-1","label":"Example actor","merged_from":[{"entity_type":"cve","entity_key":"CVE-2026-0001","label":"CVE-2026-0001"}]}"""
        ok("""{"window":"30d","items":[$threat],"total":1}""")
        val row = api.getThreatBoard("all", "30d", 5, true).items.single()
        val url = server.takeRequest().requestUrl!!
        assertEquals("all", url.queryParameter("facet"))
        assertEquals("true", url.queryParameter("include_handled"))
        assertEquals("5", url.queryParameter("min_attention"))
        assertEquals("100", url.queryParameter("limit"))
        assertEquals("CVE-2026-0001", row.mergedFrom.single().entityKey)
        ok(threat)
        api.updateThreatState(row.entityType, row.entityKey, "30d", com.example.intelfeed.data.model.ThreatStateUpdate("muted"))
        val update = server.takeRequest()
        assertEquals("PUT", update.method)
        assertEquals("/api/threat-board/threat_actor/actor-1/state?window=30d", update.path)
        assertEquals("muted", bodyOf(update)["state"]!!.jsonPrimitive.content)
    }

    @Test
    fun huntPacksUseServerLanguageAndKeepProfileAndBoardScopesDistinct() = runTest {
        val result = """{"status":"ready","language_name":"Splunk SPL","pack":{"hypotheses":[{"id":"H1","title":"Check authentication logs","telemetry":[{"source":"Identity logs","have":true}],"runnable":true}]}}"""
        ok(result)
        val pack = api.getHuntPack("cve", "CVE-2026-0001", "all")
        assertTrue(pack.pack!!.hypotheses.single().telemetry.single().have)
        assertEquals("/api/hunt-packs/cve/CVE-2026-0001?scope=all", server.takeRequest().path)
        ok(result)
        api.draftHuntPack("cve", "CVE-2026-0001", "7d", true)
        val req = server.takeRequest()
        assertEquals("POST", req.method)
        assertEquals("/api/hunt-packs/cve/CVE-2026-0001?scope=7d&more=true", req.path)
        server.enqueue(MockResponse().setBody("package bytes").setHeader("Content-Type", "application/zip"))
        api.downloadHuntPackage("cve", "CVE-2026-0001").use { assertEquals("package bytes", it.string()) }
        assertEquals("/api/hunt-packs/cve/CVE-2026-0001/package.zip", server.takeRequest().path)
    }

    @Test
    fun reportMarkingsAndTelemetryQueriesMatchTheServer() = runTest {
        ok("""{"items":[{"id":"r1","title":"Quarterly","status":"published","template_type":"manual","tlp_marking":"TLP:AMBER+STRICT"}],"total":1}""")
        val restricted = api.getIntelReports(0, 30, mapOf("status" to "published")).items.single()
        assertEquals(false, restricted.allowsPublicLink)
        assertTrue(restricted.copy(tlp = "TLP:GREEN").allowsPublicLink)
        assertEquals(false, restricted.copy(tlp = "unknown").allowsPublicLink)
        assertEquals("published", server.takeRequest().requestUrl!!.queryParameter("status"))
        ok("""{"items":[{"id":"n1","source_name":"Identity logs","content":"Collect sign-in events"}]}""")
        assertEquals("Identity logs", api.getTelemetryNotes("sign-in", "Identity logs", 30, 30).items.single().sourceName)
        val notes = server.takeRequest().requestUrl!!
        assertEquals("/api/telemetry-sources/notes", notes.encodedPath)
        assertEquals("Identity logs", notes.queryParameter("source"))
        assertEquals("sign-in", notes.queryParameter("q"))
        assertEquals("30", notes.queryParameter("offset"))
    }

    @Test
    fun reviewHistoryUsesItsOwnPaginationAndEvidenceIncludesPerArticleReviews() = runTest {
        ok("""{"rows":[{"id":"1","source":"entity_maintenance","action":"link","applied_by_name":"A. Analyst"}],"next_offset":75,"has_more":true}""")
        val history = api.getReviewFeed(null, 25, 50, null, "apply", mapOf("applied_by" to "person"))
        assertEquals(75, history.nextOffset)
        assertEquals("A. Analyst", history.rows.single().appliedByName)
        val req = server.takeRequest().requestUrl!!
        assertEquals("apply", req.queryParameter("mode"))
        assertEquals("person", req.queryParameter("applied_by"))
        assertEquals(null, req.queryParameter("pending"))
        ok("""{"adjudication_verdict":"confirmed","article_count":2,"articles":[{"entry_id":"e1","title":"Source","passages":["Passage"]}],"reviews":[{"reviewer":"analyst","verdict":"confirmed","entry_id":"e1"}]}""")
        val evidence = api.getRelationshipEvidence("rel")
        assertEquals("/api/entity-relationships/rel/evidence", server.takeRequest().path)
        assertEquals(2, evidence.articleCount)
        assertEquals(evidence.articles.single().entryId, evidence.reviews.single().entryId)
    }
}
