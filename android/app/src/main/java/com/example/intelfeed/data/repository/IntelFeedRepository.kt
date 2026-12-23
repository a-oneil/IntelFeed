package com.example.intelfeed.data.repository

import java.io.OutputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import com.example.intelfeed.data.local.AuthPreferences
import com.example.intelfeed.data.model.AttachEntryRequest
import com.example.intelfeed.data.model.BulkActionRequest
import com.example.intelfeed.data.model.Campaign
import com.example.intelfeed.data.model.BoardThreat
import com.example.intelfeed.data.model.IntelReport
import com.example.intelfeed.data.model.TelemetryNote
import com.example.intelfeed.data.model.ThreatStateUpdate
import com.example.intelfeed.data.model.Category
import com.example.intelfeed.data.model.CreateCampaignRequest
import com.example.intelfeed.data.model.Country
import com.example.intelfeed.data.model.CreateEntityNoteRequest
import com.example.intelfeed.data.model.CreateFeedRequest
import com.example.intelfeed.data.model.CreateSavedSearchRequest
import com.example.intelfeed.data.model.CreateTagRequest
import com.example.intelfeed.data.model.CursorPage
import com.example.intelfeed.data.model.Cve
import com.example.intelfeed.data.model.Cwe
import com.example.intelfeed.data.model.DailySummary
import com.example.intelfeed.data.model.DayIntel
import com.example.intelfeed.data.model.DetectionRule
import com.example.intelfeed.data.model.RuleCommitTimeline
import com.example.intelfeed.data.model.RuleVersion
import com.example.intelfeed.data.model.ShareLink
import com.example.intelfeed.data.model.articleSummary
import com.example.intelfeed.data.model.DiscoveredFeed
import com.example.intelfeed.data.model.EntityNote
import com.example.intelfeed.data.model.EntityRelationship
import com.example.intelfeed.data.model.ObservableItem
import com.example.intelfeed.data.model.EntryDetail
import com.example.intelfeed.data.model.EntryIntel
import com.example.intelfeed.data.model.EntryIntelCounts
import com.example.intelfeed.data.model.EntryItem
import com.example.intelfeed.data.model.EntryNote
import com.example.intelfeed.data.model.FeedSource
import com.example.intelfeed.data.model.IngestUrlRequest
import com.example.intelfeed.data.model.IngestUrlResponse
import com.example.intelfeed.data.model.LoginRequest
import com.example.intelfeed.data.model.LogoutRequest
import com.example.intelfeed.data.model.Malware
import com.example.intelfeed.data.model.MarkAllReadRequest
import com.example.intelfeed.data.model.Mitigation
import com.example.intelfeed.data.model.NoteRequest
import com.example.intelfeed.data.model.Product
import com.example.intelfeed.data.model.RadarFeedbackRequest
import com.example.intelfeed.data.model.SavedSearch
import com.example.intelfeed.data.model.SearchSuggestion
import com.example.intelfeed.data.model.SimilarEntry
import com.example.intelfeed.data.model.TagEntity
import com.example.intelfeed.data.model.TagIdsRequest
import com.example.intelfeed.data.model.ThreadDetail
import com.example.intelfeed.data.model.ColorSchemaDto
import com.example.intelfeed.data.model.ThreatActor
import com.example.intelfeed.data.model.ThemeDto
import com.example.intelfeed.data.model.ThemePreferenceUpdateRequest
import com.example.intelfeed.data.model.Tool
import com.example.intelfeed.data.model.Ttp
import com.example.intelfeed.data.model.UnifiedSearchRequest
import com.example.intelfeed.data.model.UnifiedSearchResponse
import com.example.intelfeed.data.model.UpdateEntityNoteRequest
import com.example.intelfeed.data.model.UserProfile
import com.example.intelfeed.data.model.Vendor
import com.example.intelfeed.data.model.WatchlistItem
import com.example.intelfeed.data.model.WatchlistRequest

import com.example.intelfeed.data.network.ApiClient
import com.example.intelfeed.data.network.IntelFeedApi
import com.example.intelfeed.util.DateUtils
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import okhttp3.OkHttpClient
import retrofit2.HttpException
import retrofit2.Response
import android.util.Log
import com.example.intelfeed.BuildConfig
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import kotlin.coroutines.cancellation.CancellationException

/**
 * The Reading views, as the web sidebar lists them: Unread (the main list) under Read, then Starred, Bookmarked and
 * Watched under Saved. ALL is not a view of its own: it is a feed or folder with "show all" on (see ScopeBanner).
 */
enum class FeedFilter(val label: String) {
    UNREAD("Unread"),
    // Articles about entities you watch (GET /api/entries?watched=true).
    WATCHED("Watched"),
    ALL("All articles"),
    STARRED("Starred"),
    BOOKMARKED("Bookmarked")
}

/** The main list's sorts. PRIORITY goes a day at a time: the day's rows that clear the priority threshold by score, then the rest by date. */
object FeedSort {
    const val NEWEST = "newest"
    const val OLDEST = "oldest"
    const val PRIORITY = "priority"
}

/** Unread counts for the Reading sheet, as the web sidebar shows them: only Unread carries one. Null means unknown (not loaded or the request failed). */
data class ViewCounts(
    val unread: Int? = null,
    // Unread rows that clear the priority threshold: the count beside "Priority" in the sort menu.
    val priority: Int? = null
) {
    fun forFilter(filter: FeedFilter): Int? = if (filter == FeedFilter.UNREAD) unread else null
}

/** A change to an entry's read/star/bookmark flags. Every screen showing entries applies these, so a star in the reader also shows in the feed list, search results and story threads. A failed request is followed by the reverse update. */
data class EntryFlagUpdate(
    val id: String,
    val isRead: Boolean? = null,
    val isStarred: Boolean? = null,
    val isBookmarked: Boolean? = null,
    /** True only after the server accepted this change. */
    val confirmed: Boolean = false
)

/** The list a day divider belongs to, sent with the day's chips and briefing so they describe the same articles (the web sends the list's feed/folder/starred/bookmarked filters too). */
data class DayScope(
    val feedId: String? = null,
    val categoryId: String? = null,
    val starred: Boolean = false,
    val bookmarked: Boolean = false
)

/** One page of an offset-paged list: the items plus whether another page exists. */
data class OffsetPage<T>(val items: List<T>, val total: Int?, val hasMore: Boolean, val nextOffset: Int)

/** Campaigns only supports status on the server. Walk its pages until this page of name
 * matches is full, or with [stopEarly] until a server page has any match, so a list can show
 * it while the rest loads. The resume offset counts server rows, including non-matches. */
internal suspend fun searchCampaignPage(
    search: String, offset: Int, limit: Int, stopEarly: Boolean = false, fetch: suspend (Int) -> OffsetPage<Campaign>
): OffsetPage<Campaign> {
    require(limit > 0)
    val matches = mutableListOf<Campaign>()
    var start = offset
    while (true) {
        val page = fetch(start)
        for ((index, item) in page.items.withIndex()) {
            if (item.name.contains(search, ignoreCase = true) || item.description?.contains(search, ignoreCase = true) == true) {
                matches.add(item)
                if (matches.size == limit) {
                    val more = index < page.items.lastIndex || page.hasMore
                    return OffsetPage(matches, null, more, start + index + 1)
                }
            }
        }
        if (!page.hasMore || page.nextOffset <= start) {
            return OffsetPage(matches, if (offset == 0) matches.size else null, false, maxOf(start, page.nextOffset))
        }
        start = page.nextOffset
        if (stopEarly && matches.isNotEmpty()) return OffsetPage(matches, null, true, start)
    }
}

/** The app's single source of server data. There is exactly one instance per process (see IntelFeedApplication), so every ViewModel shares one OkHttp client and one token-refresh lock. */
class IntelFeedRepository(
    private val authPreferences: AuthPreferences
) {
    private val apiClient = ApiClient(authPreferences)

    // Built on first use and rebuilt when the stored server URL changes, so constructing the repository never blocks the main thread on a DataStore read.
    @Volatile
    private var cachedApi: Pair<String, IntelFeedApi>? = null

    val isLoggedIn: Flow<Boolean> = authPreferences.isLoggedIn
    val serverUrl: Flow<String> = authPreferences.serverUrl
    val username: Flow<String?> = authPreferences.username

    private val _entryUpdates = MutableSharedFlow<EntryFlagUpdate>(extraBufferCapacity = 256)
    val entryUpdates: SharedFlow<EntryFlagUpdate> = _entryUpdates.asSharedFlow()
    // Keep rapid read/undo requests for one article in user order. A fixed set avoids retaining one lock per article for the lifetime of the app.
    private val readMutationLocks = Array(64) { Mutex() }

    // The signed-in user (id + role decide who may edit a shared note). Null until loaded.
    private val _currentUser = MutableStateFlow<UserProfile?>(null)
    val currentUser: StateFlow<UserProfile?> = _currentUser.asStateFlow()

    private suspend fun getApi(): IntelFeedApi {
        val serverUrl = authPreferences.getServerUrl()
        cachedApi?.let { (url, api) -> if (url == serverUrl) return api }
        readingListSupported = null
        return apiClient.createApi(serverUrl).also { cachedApi = serverUrl to it }
    }

    suspend fun currentServerUrl(): String = authPreferences.getServerUrl()

    /** HTTP client for article images: sends the session token only to the IntelFeed server itself. */
    fun imageHttpClient(): OkHttpClient = apiClient.imageHttpClient()

    /** HTTP client for audio and video: sends the session token only for the server's own Telegram files. */
    fun mediaHttpClient(): OkHttpClient = apiClient.mediaHttpClient()

    /** Like runCatching, but lets coroutine cancellation propagate. The ViewModels cancel stale loads; reporting that cancellation as a failure would show a bogus error. */
    private inline fun <T> apiCall(block: () -> T): Result<T> {
        return try {
            Result.success(block())
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (BuildConfig.DEBUG) {
                runCatching { Log.e("IntelFeedRepo", "apiCall error: ${e.message}", e) }
            }
            Result.failure(e)
        }
    }

    /** Endpoints returning Response<Unit> don't throw on 4xx/5xx; without this, failures would look like success. */
    private fun Response<*>.requireSuccess() {
        if (!isSuccessful) throw HttpException(this)
    }

    private fun <T> CursorPage<T>.toOffsetPage(offset: Int): OffsetPage<T> {
        val next = offset + items.size
        val more = total?.let { next < it } ?: (hasMore || items.isNotEmpty() && nextCursor != null)
        return OffsetPage(items, total, more && items.isNotEmpty(), next)
    }

    // AUTH

    /** [serverUrl] must be a valid http(s) URL (see ServerUrl.normalize); it is saved before signing in. */
    suspend fun login(serverUrl: String, username: String, password: String): Result<UserProfile> = apiCall {
        authPreferences.setServerUrl(serverUrl)
        val tokens = getApi().login(LoginRequest(username = username, password = password))
        // Not the previous session's user (a session that expired never went through logout()).
        _currentUser.value = null
        authPreferences.saveAuthTokens(
            accessToken = tokens.accessToken,
            refreshToken = tokens.refreshToken,
            username = username
        )
        loadCurrentUser().getOrElse { UserProfile(username = username, role = "analyst").also { _currentUser.value = it } }
    }

    // Saving the tokens starts the app's data load, which also asks for the user; with this, the sign-in and that load share one GET /api/auth/me instead of sending two.
    private val currentUserLock = Mutex()

    /** The signed-in user, loaded once per session. */
    suspend fun loadCurrentUser(): Result<UserProfile> = currentUserLock.withLock {
        _currentUser.value?.let { return@withLock Result.success(it) }
        apiCall { getApi().getMe().also { _currentUser.value = it } }
    }

    /** Clears the session locally first so the UI signs out right away, then asks the server to revoke the tokens (best effort, 5 s cap). Without the revoke, the 7-day refresh token would stay valid after logout. */
    suspend fun logout() {
        val accessToken = authPreferences.getAccessToken()
        val refreshToken = authPreferences.getRefreshToken()
        authPreferences.clear()
        _currentUser.value = null
        if (accessToken.isNullOrBlank()) return
        apiCall {
            withTimeoutOrNull(5_000) {
                getApi().logout("Bearer $accessToken", LogoutRequest(refreshToken = refreshToken))
            }
        }
    }

    // THEMES & COLOR SCHEMA

    suspend fun getThemes(): Result<List<ThemeDto>> = apiCall { getApi().getThemes() }

    suspend fun getDefaultTheme(): Result<ThemeDto?> = apiCall { getApi().getDefaultTheme() }

    suspend fun getColorSchema(): Result<ColorSchemaDto> = apiCall { getApi().getColorSchema() }

    suspend fun updateThemePreference(themeId: String?): Result<UserProfile?> = apiCall {
        val resp = getApi().updateThemePreference(
            ThemePreferenceUpdateRequest(
                themeId = themeId,
                clearTheme = themeId == null
            )
        )
        val updated = _currentUser.value?.copy(themeId = resp.themeId)
        _currentUser.value = updated
        updated
    }

    // FEED

    // Null until the first main-list load; false on a server without GET /api/entries/reading-list (before 2026-12), until a first page finds it. Reset when the server changes.
    @Volatile
    private var readingListSupported: Boolean? = null

    /** False once the server turned out to have no reading list: the Priority sort is then unavailable. */
    val supportsReadingList: Boolean get() = readingListSupported != false

    /** True when [filter] with no feed, folder or day filter is the main list, which the web reads from GET /api/entries/reading-list. */
    fun isMainList(filter: FeedFilter, feedId: String?, categoryId: String?, dayFocus: com.example.intelfeed.data.model.DayFocus?) =
        filter == FeedFilter.UNREAD && feedId == null && categoryId == null && dayFocus == null

    suspend fun getEntries(
        filter: FeedFilter,
        cursor: String? = null,
        feedId: String? = null,
        categoryId: String? = null,
        limit: Int = 30,
        // "Hide read". The main list sends it as unread_only; a feed or folder's Unread view is unread anyway.
        hideRead: Boolean = false,
        // newest, oldest or priority (the main list only; elsewhere priority falls back to newest).
        sort: String = FeedSort.NEWEST,
        // A day chip's filter: that day's articles only, narrowed like the web's day focus.
        dayFocus: com.example.intelfeed.data.model.DayFocus? = null,
        // The reader's own "Priority starts at" (0–10); null follows the server's threshold.
        priorityFloor: Double? = null
    ): Result<CursorPage<EntryItem>> = apiCall {
        // The chip's day, when the filter is on that day (the web's behavior).
        val focusBounds = dayFocus?.takeIf { it.window == com.example.intelfeed.data.model.FocusWindow.DAY }?.let { DateUtils.dayBounds(it.dayKey) }
        // On a server older than the reading list the main list is the plain article list, newest or oldest first.
        // A first page asks again, so a server upgraded while the app was open is picked up on the next refresh; later pages follow the first.
        val readingList = isMainList(filter, feedId, categoryId, dayFocus) && (cursor == null || readingListSupported != false)
        val page = if (readingList) try {
            getApi().getReadingList(
                sort = sort,
                unreadOnly = hideRead,
                limit = limit,
                cursor = cursor,
                tz = TimeZone.getDefault().id,
                priorityFloor = priorityFloor
            ).also { readingListSupported = true }
        } catch (e: HttpException) {
            // An older server has no such route: it answers 404, or reads "reading-list" as an article id and rejects it (400 / 422). Only a first page decides (a later page's 400 is a real error, such as a stale cursor), and only while the server hasn't already answered one.
            if (cursor != null || readingListSupported == true || e.code() !in setOf(400, 404, 405, 422)) throw e
            readingListSupported = false
            null
        } else null
        if (page != null) {
            CursorPage(items = page.items.mapNotNull { it.toEntryItem() }, nextCursor = page.nextCursor, hasMore = page.hasMore)
        } else {
            val mainList = isMainList(filter, feedId, categoryId, dayFocus)
            getApi().getEntries(
                isRead = if ((filter == FeedFilter.UNREAD && !mainList) || hideRead) false else null,
                isStarred = if (filter == FeedFilter.STARRED) true else null,
                isBookmarked = if (filter == FeedFilter.BOOKMARKED) true else null,
                feedId = feedId,
                categoryId = categoryId,
                since = run {
                    // A chip filter with its own range sets the window.
                    when (val window = dayFocus?.window) {
                        com.example.intelfeed.data.model.FocusWindow.H24, com.example.intelfeed.data.model.FocusWindow.D7,
                        com.example.intelfeed.data.model.FocusWindow.D30 ->
                            isoTimestamp(System.currentTimeMillis() - (window.hours ?: 24) * HOUR_MS)
                        com.example.intelfeed.data.model.FocusWindow.ALL -> null
                        else -> focusBounds?.first
                    }
                },
                sort = if (sort == FeedSort.OLDEST) FeedSort.OLDEST else FeedSort.NEWEST,
                limit = limit,
                cursor = cursor,
                watched = if (filter == FeedFilter.WATCHED) true else null,
                before = focusBounds?.second,
                focus = dayFocus?.params.orEmpty()
            )
        }
    }

    /** Ranked rows of the Priority Queue, for the alert worker. The web no longer lists it as a view, but the endpoint ranks across days, which is what alerts need. */
    suspend fun getPriorityQueuePage(cursor: String? = null, limit: Int = 50): Result<CursorPage<EntryItem>> = apiCall {
        val pq = getApi().getPriorityQueue(limit = limit, cursor = cursor)
        val items = pq.items.mapNotNull { item ->
            when {
                item.entry != null -> item.entry.copy(priorityScore = item.score, awaitingStory = item.awaitingStory)
                item.thread != null -> {
                    val key = item.thread.slug ?: item.thread.id ?: return@mapNotNull null
                    EntryItem(
                        id = "thread:$key",
                        title = item.thread.title ?: "Story",
                        summary = item.thread.summary,
                        publishedAt = item.thread.lastSeen,
                        priorityScore = item.score,
                        isRead = item.thread.unreadCount == 0,
                        thread = item.thread
                    )
                }
                else -> null
            }
        }
        CursorPage(items = items, nextCursor = pq.nextCursor, hasMore = pq.hasMore)
    }

    /** The Unread count (dedup=true, like the web sidebar) and the unread rows clearing the priority threshold at [priorityFloor]. A failed count is null. */
    suspend fun getViewCounts(priorityFloor: Double? = null): ViewCounts = coroutineScope {
        val api = getApi()
        val unread = async { apiCall { api.countEntries(isRead = false).total }.getOrNull() }
        val priority = async { apiCall { api.getPriorityUnreadCount(priorityFloor).unreadCount }.getOrNull() }
        ViewCounts(unread = unread.await(), priority = priority.await())
    }

    /** Saves "Priority starts at" to the account (PATCH /api/auth/me/settings, shared with the web). Null follows the server's threshold. */
    suspend fun setPriorityFloor(floor: Double?): Result<UserProfile> = apiCall {
        val value = floor?.let { kotlinx.serialization.json.JsonPrimitive(it) } ?: kotlinx.serialization.json.JsonNull
        val updated = getApi().patchUserSettings(
            com.example.intelfeed.data.model.UserSettingsPatch(kotlinx.serialization.json.JsonObject(mapOf("priority_floor" to value)))
        )
        // The PATCH answers with the whole profile; keep the theme we already know if it is left out.
        val merged = updated.copy(themeId = updated.themeId ?: _currentUser.value?.themeId)
        _currentUser.value = merged
        merged
    }


    /** The web list's per-article intel badges, in batches of 100 ids like the web client. Entries without anything extracted aren't in the map; a batch that fails is left out. */
    suspend fun getIntelCounts(ids: List<String>): Map<String, EntryIntelCounts> {
        val api = getApi()
        val out = mutableMapOf<String, EntryIntelCounts>()
        for (batch in ids.distinct().chunked(100)) {
            val element = apiCall { api.getIntelCounts(batch) }.getOrNull() as? JsonObject ?: continue
            element.forEach { (id, value) ->
                runCatching { apiClient.json.decodeFromJsonElement(EntryIntelCounts.serializer(), value) }.getOrNull()?.let { out[id] = it }
            }
        }
        return out
    }


    suspend fun getRansomwareDisclosures(
        offset: Int, sort: String, groups: List<String>, sectors: List<String>, countries: List<String>,
        watchedOnly: Boolean, sinceDays: Int?, q: String?
    ): Result<com.example.intelfeed.data.model.RansomwareDisclosurePage> = apiCall {
        getApi().getRansomwareDisclosures(60, offset, sort, groups, sectors, countries, if (watchedOnly) true else null, sinceDays, q?.trim()?.ifEmpty { null })
    }

    suspend fun getRansomwareStats(days: Int): Result<com.example.intelfeed.data.model.RansomwareStats> =
        apiCall { getApi().getRansomwareStats(days) }

    suspend fun getEntityGraph(type: String, id: String, windowDays: Int? = null): Result<com.example.intelfeed.data.model.EntityGraph> = apiCall {
        apiClient.json.decodeFromJsonElement(com.example.intelfeed.data.model.EntityGraph.serializer(), getApi().getEntityGraph(type, id, 1, windowDays))
    }

    suspend fun getAttackMatrix(domain: String, days: Int?): Result<com.example.intelfeed.data.model.AttackMatrix> =
        apiCall { getApi().getAttackMatrix(domain, days) }

    // ENTITY TIMELINE. [type] is the server's type name in these paths (see EntityType.timelinePath).

    suspend fun getMentionsTimeseries(type: String, id: String, window: String): Result<com.example.intelfeed.data.model.MentionsTimeseries> =
        apiCall { getApi().getMentionsTimeseries(type, id, window) }

    suspend fun getEntityTimeline(type: String, id: String): Result<List<com.example.intelfeed.data.model.TimelineEvent>> =
        apiCall { getApi().getEntityTimeline(type, id).events }

    suspend fun getWhatsNew(type: String, id: String): Result<List<com.example.intelfeed.data.model.WhatsNewItem>> =
        apiCall { getApi().getWhatsNew(type, id).items }

    suspend fun getEntityStories(type: String, id: String): Result<List<com.example.intelfeed.data.model.EntityStory>> =
        apiCall { getApi().getEntityStories(type, id).items }

    // INTELLIGENCE REQUIREMENTS (shared, server-side keyword matching)

    suspend fun getRequirements(): Result<List<com.example.intelfeed.data.model.Requirement>> = apiCall { getApi().getRequirements().items }

    suspend fun getRequirementMatches(id: String, offset: Int = 0): Result<OffsetPage<com.example.intelfeed.data.model.RequirementMatch>> =
        apiCall { getApi().getRequirementMatches(id, offset = offset).toOffsetPage(offset) }

    suspend fun getCategories(): Result<List<Category>> = apiCall { getApi().getCategories() }

    /** Every feed (the web client also asks for 1000; a limit of 100 cut the feed list off at 100 of ~300 feeds). */
    suspend fun getFeeds(): Result<List<FeedSource>> = apiCall { getApi().getFeeds(limit = 1000).items }

    suspend fun createFeed(
        url: String,
        categoryId: String? = null,
        title: String? = null,
        fetchIntervalMinutes: Int? = null
    ): Result<FeedSource> = apiCall {
        getApi().createFeed(CreateFeedRequest(url = url, categoryId = categoryId, title = title, fetchIntervalMinutes = fetchIntervalMinutes))
    }

    /** Feeds found at [url] (a feed or a website address). Fails with NoSuchElementException when there are none. */
    suspend fun discoverFeeds(url: String): Result<List<DiscoveredFeed>> = apiCall {
        val found = parseDiscoveredFeeds(getApi().discoverFeed(IngestUrlRequest(url)), apiClient.json)
        if (found.isEmpty()) throw NoSuchElementException("No feed found at $url")
        found
    }

    // ENTRY STATE. Each change is broadcast before the request (optimistic) and reversed on failure.

    suspend fun setRead(id: String, read: Boolean): Result<Unit> =
        readMutationLocks[id.hashCode() and (readMutationLocks.size - 1)].withLock {
            changeFlags(listOf(id), EntryFlagUpdate(id, isRead = read), EntryFlagUpdate(id, isRead = !read)) {
                val response = if (read) getApi().markRead(id) else getApi().markUnread(id)
                response.requireSuccess()
            }
        }

    suspend fun setStarred(id: String, starred: Boolean): Result<Unit> =
        changeFlags(listOf(id), EntryFlagUpdate(id, isStarred = starred), EntryFlagUpdate(id, isStarred = !starred)) {
            getApi().bulkAction(BulkActionRequest(listOf(id), if (starred) "star" else "unstar")).requireSuccess()
        }

    suspend fun setBookmarked(id: String, bookmarked: Boolean): Result<Unit> =
        changeFlags(listOf(id), EntryFlagUpdate(id, isBookmarked = bookmarked), EntryFlagUpdate(id, isBookmarked = !bookmarked)) {
            getApi().bulkAction(BulkActionRequest(listOf(id), if (bookmarked) "bookmark" else "unbookmark")).requireSuccess()
        }

    /** Applies one flag to many entries with POST /api/entries/bulk-action. [previous] holds each entry's current value so a failure can restore it. */
    suspend fun bulkSet(action: BulkAction, previous: Map<String, Boolean>): Result<Unit> {
        val ids = previous.keys.toList()
        if (ids.isEmpty()) return Result.success(Unit)
        // emit, not tryEmit: tryEmit silently drops updates once the buffer (256) is full, so marking a long selection read would leave part of it looking unread.
        ids.forEach { _entryUpdates.emit(action.update(it, action.value)) }
        val result = apiCall { getApi().bulkAction(BulkActionRequest(ids, action.serverAction)).requireSuccess() }
        if (result.isSuccess) ids.forEach { _entryUpdates.emit(action.update(it, action.value).copy(confirmed = true)) }
        else previous.forEach { (id, old) -> _entryUpdates.emit(action.update(id, old)) }
        return result
    }

    private suspend fun changeFlags(
        ids: List<String>,
        optimistic: EntryFlagUpdate,
        revert: EntryFlagUpdate,
        request: suspend () -> Unit
    ): Result<Unit> {
        _entryUpdates.emit(optimistic)
        val result = apiCall { request() }
        if (result.isSuccess) _entryUpdates.emit(optimistic.copy(confirmed = true))
        else if (ids.isNotEmpty()) _entryUpdates.emit(revert)
        return result
    }

    /** Marks unread entries read, limited to [feedId] / [categoryId] when given; with neither, every feed. [priorityOnly] limits it to the Priority Queue's articles (`radar_only`, as the web's Priority Queue sends), so clearing the queue doesn't mark every other unread article read. */
    /** Marks unread entries read, limited to [feedId] / [categoryId] when given and to the Starred / Bookmarked / Watched view; with none of them, every feed. Returns the undo token, or null when nothing was marked. */
    suspend fun markAllRead(
        feedId: String? = null,
        categoryId: String? = null,
        filter: FeedFilter? = null
    ): Result<com.example.intelfeed.data.model.MarkAllReadResponse> = apiCall {
        getApi().markAllRead(
            MarkAllReadRequest(
                feedId = feedId,
                categoryId = categoryId,
                isStarred = if (filter == FeedFilter.STARRED) true else null,
                isBookmarked = if (filter == FeedFilter.BOOKMARKED) true else null,
                watched = if (filter == FeedFilter.WATCHED) true else null
            )
        )
    }

    /** Puts back to unread exactly what one mark-all-read changed (the token lasts 15 minutes and works once). */
    suspend fun undoMarkAllRead(token: String): Result<Unit> = apiCall {
        getApi().undoMarkAllRead(com.example.intelfeed.data.model.MarkReadUndoRequest(token)).requireSuccess()
    }

    /** Marks every unread article published on the local day [dayKey] read, in the feed/folder if given (the web's day button). */
    suspend fun markDayRead(dayKey: String, feedId: String? = null, categoryId: String? = null): Result<Unit> = apiCall {
        val (since, before) = DateUtils.dayBounds(dayKey) ?: error("Bad day key $dayKey")
        getApi().markAllRead(MarkAllReadRequest(feedId = feedId, categoryId = categoryId, since = since, before = before))
        Unit
    }

    // READER

    /** The article's AI summary (the current entry_analysis), or null when it has none. */
    suspend fun getArticleSummary(entryId: String): Result<com.example.intelfeed.data.model.ArticleSummary?> = apiCall {
        getApi().getAiResults("entry", entryId).articleSummary()
    }

    /** The article, with the score and signals judged at the reader's own priority floor so it matches its list row. */
    suspend fun getEntryDetail(id: String): Result<EntryDetail> = apiCall { getApi().getEntryDetail(id, _currentUser.value?.priorityFloor) }

    /** Loads the entities linked to an entry from the per-type endpoints in parallel, the same ones the web reader uses. A type that fails is left empty rather than failing the whole panel. */
    suspend fun getEntryIntel(id: String): EntryIntel = coroutineScope {
        val api = getApi()
        val actors = async { apiCall { api.getEntryThreatActors(id) }.getOrDefault(emptyList()) }
        val malware = async { apiCall { api.getEntryMalware(id) }.getOrDefault(emptyList()) }
        val cves = async { apiCall { api.getEntryCves(id) }.getOrDefault(emptyList()) }
        val ttps = async { apiCall { api.getEntryTtps(id) }.getOrDefault(emptyList()) }
        val countries = async { apiCall { api.getEntryCountries(id) }.getOrDefault(emptyList()) }
        val tools = async { apiCall { api.getEntryTools(id) }.getOrDefault(emptyList()) }
        val vendors = async { apiCall { api.getEntryVendors(id) }.getOrDefault(emptyList()) }
        val products = async { apiCall { api.getEntryProducts(id) }.getOrDefault(emptyList()) }
        val cwes = async { apiCall { decodeItems(api.getEntryCwes(id), Cwe.serializer()) }.getOrDefault(emptyList()) }
        val mitigations = async { apiCall { decodeItems(api.getEntryMitigations(id), Mitigation.serializer()) }.getOrDefault(emptyList()) }
        val observables = async { apiCall { decodeItems(api.getEntryObservables(id), ObservableItem.serializer()) }.getOrDefault(emptyList()) }
        EntryIntel(
            threatActors = actors.await(),
            malware = malware.await(),
            cves = cves.await(),
            ttps = ttps.await(),
            countries = countries.await(),
            tools = tools.await(),
            vendors = vendors.await(),
            products = products.await(),
            cwes = cwes.await(),
            mitigations = mitigations.await(),
            observables = observables.await()
        )
    }

    /** Glossary terms found in the article, as the web reader gets them. */
    suspend fun detectGlossary(entryId: String): Result<List<com.example.intelfeed.data.model.GlossaryMatch>> = apiCall {
        decodeItems(getApi().detectGlossary(com.example.intelfeed.data.model.GlossaryDetectRequest(entryId)), com.example.intelfeed.data.model.GlossaryMatch.serializer())
    }

    /** Decodes a list response item by item, skipping items that don't fit [serializer]. Accepts a bare array or an object holding one under "items" (or "matches"/"results"). */
    private fun <T> decodeItems(element: kotlinx.serialization.json.JsonElement, serializer: kotlinx.serialization.KSerializer<T>): List<T> {
        val array = when (element) {
            is kotlinx.serialization.json.JsonArray -> element
            is JsonObject -> listOf("items", "matches", "results").firstNotNullOfOrNull { element[it] as? kotlinx.serialization.json.JsonArray }
            else -> null
        } ?: return emptyList()
        return array.mapNotNull { item -> runCatching { apiClient.json.decodeFromJsonElement(serializer, item) }.getOrNull() }
    }

    suspend fun getSimilarEntries(id: String): Result<List<SimilarEntry>> = apiCall {
        getApi().getSimilarEntries(id).items
    }

    /** Creates (or returns) the entry's public share link, as an absolute URL on the server. */
    suspend fun createShareLink(id: String): Result<String> = apiCall {
        val link = getApi().createShareLink(id)
        val path = link.url ?: link.token?.let { "/shared/$it" } ?: error("The server didn't return a link")
        if (path.startsWith("http")) path else currentServerUrl().trimEnd('/') + "/" + path.trimStart('/')
    }

    suspend fun sendRadarFeedback(entryId: String, verdict: Int): Result<Unit> = apiCall {
        getApi().sendRadarFeedback(RadarFeedbackRequest(entryId, verdict)).requireSuccess()
    }

    suspend fun ingestUrl(url: String): Result<IngestUrlResponse> = apiCall {
        getApi().ingestUrl(IngestUrlRequest(url))
    }

    /** The saved AI briefing for [dayKey] (local YYYY-MM-DD) in [scope], or null when there is none. Never generates one. */
    suspend fun getDailySummary(dayKey: String, scope: DayScope = DayScope()): Result<DailySummary?> = apiCall {
        val element = getApi().getDailySummary(
            dayKey, scope.feedId, scope.categoryId,
            isStarred = scope.starred.takeIf { it }, isBookmarked = scope.bookmarked.takeIf { it }
        )
        if (element is JsonNull) null else apiClient.json.decodeFromJsonElement(DailySummary.serializer(), element)
    }

    /** Writes the day's AI summary for this scope (or returns the one already saved). Spends AI tokens, like the web's "Summarize day". */
    suspend fun generateDailySummary(dayKey: String, scope: DayScope = DayScope()): Result<DailySummary?> = apiCall {
        val (since, before) = DateUtils.dayBounds(dayKey) ?: error("Bad day key $dayKey")
        val element = getApi().generateDailySummary(
            com.example.intelfeed.data.model.DailySummaryRequest(
                dayKey = dayKey, since = since, before = before, feedId = scope.feedId, categoryId = scope.categoryId,
                isStarred = scope.starred.takeIf { it }, isBookmarked = scope.bookmarked.takeIf { it }
            )
        )
        if (element is JsonNull) null else apiClient.json.decodeFromJsonElement(DailySummary.serializer(), element)
    }

    /** The day divider's topic chips for [dayKey] (local YYYY-MM-DD) in [scope]. Null on a day with no data. */
    suspend fun getDayIntel(dayKey: String, scope: DayScope = DayScope()): Result<DayIntel?> = apiCall {
        val (since, before) = DateUtils.dayBounds(dayKey) ?: error("Bad day key $dayKey")
        val element = getApi().getDayIntel(
            since, before, scope.feedId, scope.categoryId,
            isStarred = scope.starred.takeIf { it }, isBookmarked = scope.bookmarked.takeIf { it }
        )
        if (element !is JsonObject) null else apiClient.json.decodeFromJsonElement(DayIntel.serializer(), element)
    }

    // NOTES ON ARTICLES

    suspend fun getNotes(entryId: String): Result<List<EntryNote>> = apiCall {
        getApi().getEntryNotes(entryId).sortedWith(compareByDescending<EntryNote> { it.isPinned }.thenByDescending { it.updatedAt ?: it.createdAt })
    }

    suspend fun createNote(entryId: String, title: String, body: String, pinned: Boolean = false): Result<EntryNote> = apiCall {
        getApi().createEntryNote(entryId, NoteRequest(title = title, contentMarkdown = body, isPinned = pinned))
    }

    suspend fun getThreadNotes(threadId: String): Result<com.example.intelfeed.data.model.ThreadNotes> = apiCall {
        val notes = getApi().getThreadNotes(threadId)
        notes.copy(story = notes.story.sortedWith(compareByDescending<EntryNote> { it.isPinned }.thenByDescending { it.updatedAt ?: it.createdAt }))
    }

    suspend fun createThreadNote(threadId: String, title: String, body: String, pinned: Boolean): Result<EntryNote> = apiCall {
        getApi().createThreadNote(threadId, NoteRequest(title = title, contentMarkdown = body, isPinned = pinned))
    }

    suspend fun updateNote(id: String, title: String, body: String, pinned: Boolean): Result<EntryNote> = apiCall {
        getApi().updateNote(id, NoteRequest(title = title, contentMarkdown = body, isPinned = pinned))
    }

    suspend fun deleteNote(id: String): Result<Unit> = apiCall { getApi().deleteNote(id).requireSuccess() }

    // TAGS

    suspend fun getTags(): Result<List<TagEntity>> = apiCall { getApi().getTags().sortedBy { it.name.lowercase() } }

    suspend fun getEntryTags(entryId: String): Result<List<TagEntity>> = apiCall { getApi().getEntryTags(entryId) }

    suspend fun createTag(name: String): Result<TagEntity> = apiCall { getApi().createTag(CreateTagRequest(name = name)) }

    suspend fun addEntryTag(entryId: String, tagId: String): Result<Unit> = apiCall {
        getApi().addEntryTags(entryId, TagIdsRequest(listOf(tagId))).requireSuccess()
    }

    suspend fun removeEntryTag(entryId: String, tagId: String): Result<Unit> = apiCall {
        getApi().removeEntryTag(entryId, tagId).requireSuccess()
    }

    suspend fun getThreadTags(threadId: String): Result<List<TagEntity>> = apiCall { getApi().getThreadTags(threadId) }

    suspend fun addThreadTag(threadId: String, tagId: String): Result<Unit> = apiCall {
        getApi().addThreadTags(threadId, TagIdsRequest(listOf(tagId))).requireSuccess()
    }

    suspend fun removeThreadTag(threadId: String, tagId: String): Result<Unit> = apiCall {
        getApi().removeThreadTag(threadId, tagId).requireSuccess()
    }

    // PLAYBACK

    /** Where to resume a media item, in seconds: 0 when it was never played or was finished. */
    suspend fun getPlaybackPosition(mediaId: String): Result<Int> = apiCall {
        val element = getApi().getPlaybackProgress(mediaId)
        if (element is JsonNull) 0
        else apiClient.json.decodeFromJsonElement(com.example.intelfeed.data.model.PlaybackProgress.serializer(), element)
            .let { if (it.isCompleted) 0 else it.positionSeconds }
    }

    suspend fun savePlaybackPosition(mediaId: String, seconds: Int): Result<Unit> = apiCall {
        getApi().savePlaybackProgress(mediaId, com.example.intelfeed.data.model.PlaybackUpdate(seconds)).requireSuccess()
    }

    suspend fun markPlaybackComplete(mediaId: String): Result<Unit> = apiCall { getApi().markPlaybackComplete(mediaId).requireSuccess() }

    suspend fun deleteTag(tagId: String): Result<Unit> = apiCall {
        getApi().deleteTag(tagId).requireSuccess()
    }

    // STORY THREADS

    suspend fun getThread(slug: String): Result<ThreadDetail> = apiCall { getApi().getThread(slug) }

    suspend fun markThreadOpened(threadId: String): Result<Unit> = apiCall {
        getApi().markThreadOpened(threadId).requireSuccess()
    }

    /** Sets the story's own star. The server only toggles, so it is called only when the state differs; returns the server's state. */
    suspend fun setThreadStarred(threadId: String, current: Boolean, starred: Boolean): Result<Boolean> = apiCall {
        if (current == starred) starred else getApi().toggleThreadStar(threadId).isStarred
    }

    suspend fun setThreadBookmarked(threadId: String, current: Boolean, bookmarked: Boolean): Result<Boolean> = apiCall {
        if (current == bookmarked) bookmarked else getApi().toggleThreadBookmark(threadId).isBookmarked
    }

    suspend fun createThreadShareLink(threadId: String): Result<String> = apiCall {
        val link = getApi().createThreadShareLink(threadId)
        val path = link.url ?: link.token?.let { "/shared/story/$it" } ?: error("The server didn't return a link")
        if (path.startsWith("http")) path else currentServerUrl().trimEnd('/') + "/" + path.trimStart('/')
    }

    suspend fun getRuleVersions(id: String): Result<List<RuleVersion>> = apiCall { getApi().getRuleVersions(id) }

    suspend fun getRuleCommits(id: String): Result<RuleCommitTimeline> = apiCall { getApi().getRuleCommits(id) }

    suspend fun getHuntPack(type: String, key: String, scope: String) = apiCall { getApi().getHuntPack(type, key, scope) }

    suspend fun draftHuntPack(type: String, key: String, scope: String, more: Boolean) = apiCall {
        getApi().draftHuntPack(type, key, scope, more)
    }

    suspend fun saveHuntPackage(type: String, key: String, openDestination: () -> OutputStream) =
        withContext(Dispatchers.IO) {
            apiCall {
                getApi().downloadHuntPackage(type, key).use { body ->
                    openDestination().use { output -> body.byteStream().copyTo(output) }
                }
            }
        }

    suspend fun getThreatBoard(facet: String, window: String, minimumSources: Int, includeHandled: Boolean) = apiCall {
        val board = getApi().getThreatBoard(facet, window, minimumSources, includeHandled)
        OffsetPage(board.items, board.total, false, board.items.size)
    }

    suspend fun updateThreatState(threat: BoardThreat, window: String, state: String) = apiCall {
        getApi().updateThreatState(threat.entityType, threat.entityKey, window, ThreatStateUpdate(state))
    }

    suspend fun getContextColumns(type: String) = apiCall { getApi().getContextColumns(type) }

    suspend fun getReportTemplates() = apiCall { getApi().getReportTemplates().templates }

    suspend fun getTelemetryNoteCounts() = apiCall { getApi().getTelemetryNoteCounts() }

    suspend fun getIntelReports(offset: Int, filters: Map<String, String>): Result<OffsetPage<IntelReport>> = apiCall {
        getApi().getIntelReports(offset, PAGE, filters).toOffsetPage(offset)
    }

    suspend fun getReportMarkdown(id: String): Result<String> = apiCall {
        getApi().getReportMarkdown(id).use { it.string() }
    }

    suspend fun hasReportShare(id: String): Result<Boolean> = apiCall {
        val link = getApi().getReportShare(id)
        link !is JsonNull && apiClient.json.decodeFromJsonElement(ShareLink.serializer(), link).token != null
    }

    suspend fun revokeReportShare(id: String): Result<Unit> = apiCall {
        getApi().revokeReportShare(id).requireSuccess()
    }

    suspend fun shareReport(report: IntelReport): Result<String> = apiCall {
        require(report.allowsPublicLink) { "This report’s TLP marking restricts public sharing." }
        val token = getApi().shareReport(report.id).token ?: error("The server did not return a share token")
        currentServerUrl().trimEnd('/') + "/shared/report/" + android.net.Uri.encode(token)
    }

    suspend fun getTelemetryNotes(search: String?, source: String?, offset: Int): Result<OffsetPage<TelemetryNote>> = apiCall {
        getApi().getTelemetryNotes(search, source, PAGE, offset).toOffsetPage(offset)
    }

    /** Notes on articles and stories, up to 200 like the web's Notes page; [pinned] keeps the pinned ones. */
    suspend fun listNotes(search: String?, pinned: Boolean = false): Result<List<com.example.intelfeed.data.model.EntryNote>> = apiCall {
        getApi().listNotes(search, if (pinned) true else null).items
    }

    /** Entity notes across every entity, up to 200. */
    suspend fun searchEntityNotes(search: String?): Result<List<com.example.intelfeed.data.model.EntityNote>> = apiCall {
        getApi().searchEntityNotes(search).items
    }

    /** Telemetry source notes, up to 200 (the Notes page lists them with the rest). */
    suspend fun listTelemetryNotes(search: String?): Result<List<TelemetryNote>> = apiCall {
        getApi().getTelemetryNotes(search, null, 200, 0).items
    }

    // WORKBENCH LISTS (offset-paged)

    suspend fun getThreatActors(
        search: String? = null, offset: Int = 0, limit: Int = PAGE,
        filters: Map<String, String> = emptyMap()
    ): Result<OffsetPage<ThreatActor>> = apiCall {
        getApi().getThreatActors(search = search, offset = offset, limit = limit, filters = filters).toOffsetPage(offset)
    }

    suspend fun getMalware(
        search: String? = null, offset: Int = 0, limit: Int = PAGE,
        filters: Map<String, String> = emptyMap()
    ): Result<OffsetPage<Malware>> = apiCall {
        getApi().getMalware(search = search, offset = offset, limit = limit, filters = filters).toOffsetPage(offset)
    }

    suspend fun getCves(
        search: String? = null, offset: Int = 0, limit: Int = PAGE,
        filters: Map<String, String> = emptyMap()
    ): Result<OffsetPage<Cve>> = apiCall {
        getApi().getCves(search = search, offset = offset, limit = limit, filters = filters).toOffsetPage(offset)
    }

    suspend fun getTtps(
        search: String? = null, offset: Int = 0, limit: Int = PAGE,
        filters: Map<String, String> = emptyMap()
    ): Result<OffsetPage<Ttp>> = apiCall {
        getApi().getTtps(search = search, offset = offset, limit = limit, filters = filters).toOffsetPage(offset)
    }

    suspend fun getCampaigns(
        search: String? = null, offset: Int = 0, limit: Int = PAGE, status: String? = null, stopEarly: Boolean = false
    ): Result<OffsetPage<Campaign>> = apiCall {
        val api = getApi()
        if (search.isNullOrBlank()) {
            api.getCampaigns(status, limit, offset).toOffsetPage(offset)
        } else {
            searchCampaignPage(search.trim(), offset, limit, stopEarly) { start ->
                api.getCampaigns(status, limit = 100, offset = start).toOffsetPage(start)
            }
        }
    }

    suspend fun createCampaign(name: String, description: String? = null): Result<Campaign> =
        apiCall { getApi().createCampaign(CreateCampaignRequest(name = name.trim(), description = description?.trim())) }

    suspend fun attachEntryToCampaign(campaignId: String, entryId: String): Result<Unit> =
        apiCall { getApi().attachEntryToCampaign(campaignId, AttachEntryRequest(entryId)).requireSuccess() }

    /** One request for any number of articles (one article uses the single-entry route, like the web reader). */
    suspend fun attachEntriesToCampaign(campaignId: String, entryIds: List<String>): Result<Unit> = when (entryIds.size) {
        0 -> Result.success(Unit)
        1 -> attachEntryToCampaign(campaignId, entryIds.first())
        else -> apiCall {
            getApi().attachEntriesToCampaign(campaignId, com.example.intelfeed.data.model.EntryIdsRequest(entryIds.distinct())).requireSuccess()
        }
    }

    suspend fun detachEntryFromCampaign(campaignId: String, entryId: String): Result<Unit> =
        apiCall { getApi().detachEntryFromCampaign(campaignId, entryId).requireSuccess() }

    suspend fun getCampaignsByEntry(entryId: String): Result<List<String>> =
        apiCall { getApi().getCampaignsByEntry(entryId) }

    suspend fun getCampaignEntries(
        campaignId: String,
        isRead: Boolean? = null,
        limit: Int = 30,
        cursor: String? = null
    ): Result<CursorPage<EntryItem>> = apiCall {
        getApi().getEntries(
            campaignId = campaignId,
            isRead = isRead,
            limit = limit,
            cursor = cursor
        )
    }

    suspend fun getDetectionRules(
        search: String? = null, offset: Int = 0, limit: Int = PAGE,
        filters: Map<String, String> = emptyMap()
    ): Result<OffsetPage<DetectionRule>> = apiCall {
        getApi().getDetectionRules(search = search, offset = offset, limit = limit, filters = filters).toOffsetPage(offset)
    }

    suspend fun getVendors(
        search: String? = null, offset: Int = 0, limit: Int = PAGE,
        filters: Map<String, String> = emptyMap()
    ): Result<OffsetPage<Vendor>> = apiCall {
        getApi().getVendors(search = search, offset = offset, limit = limit, filters = filters).toOffsetPage(offset)
    }

    suspend fun getProducts(
        search: String? = null, offset: Int = 0, limit: Int = PAGE,
        filters: Map<String, String> = emptyMap()
    ): Result<OffsetPage<Product>> = apiCall {
        getApi().getProducts(search = search, offset = offset, limit = limit, filters = filters).toOffsetPage(offset)
    }

    suspend fun getTools(
        search: String? = null, offset: Int = 0, limit: Int = PAGE,
        filters: Map<String, String> = emptyMap()
    ): Result<OffsetPage<Tool>> = apiCall {
        getApi().getTools(search = search, offset = offset, limit = limit, filters = filters).toOffsetPage(offset)
    }

    suspend fun getCountries(
        search: String? = null, offset: Int = 0, limit: Int = PAGE,
        filters: Map<String, String> = emptyMap()
    ): Result<OffsetPage<Country>> = apiCall {
        getApi().getCountries(search = search, offset = offset, limit = limit, filters = filters).toOffsetPage(offset)
    }

    suspend fun getMitigations(
        search: String? = null, offset: Int = 0, limit: Int = PAGE,
        filters: Map<String, String> = emptyMap()
    ): Result<OffsetPage<Mitigation>> = apiCall {
        getApi().getMitigations(search = search, offset = offset, limit = limit, filters = filters).toOffsetPage(offset)
    }

    suspend fun getCwes(
        search: String? = null, offset: Int = 0, limit: Int = PAGE,
        filters: Map<String, String> = emptyMap()
    ): Result<OffsetPage<Cwe>> = apiCall {
        getApi().getCwes(search = search, offset = offset, limit = limit, filters = filters).toOffsetPage(offset)
    }

    suspend fun getObservables(
        search: String? = null, offset: Int = 0, limit: Int = PAGE,
        kind: String? = null,
        filters: Map<String, String> = emptyMap()
    ): Result<OffsetPage<ObservableItem>> = apiCall {
        getApi().getObservables(search = search, kind = kind, offset = offset, limit = limit, filters = filters).toOffsetPage(offset)
    }

    // ENTITY DETAIL

    suspend fun getThreatActor(id: String): Result<ThreatActor> = apiCall { getApi().getThreatActor(id) }
    suspend fun getMalwareDetail(id: String): Result<Malware> = apiCall { getApi().getMalwareDetail(id) }
    /** [cveId] is the identifier (CVE-2024-1234), which is what the detail route takes. */
    suspend fun getCveDetail(cveId: String): Result<Cve> = apiCall { getApi().getCveDetail(cveId) }
    suspend fun getCweDetail(cweId: String): Result<Cwe> = apiCall { getApi().getCweDetail(cweId) }
    suspend fun getObservable(id: String): Result<ObservableItem> = apiCall { getApi().getObservable(id) }
    suspend fun getTtpByTechnique(techniqueId: String): Result<Ttp> = apiCall { getApi().getTtpByTechnique(techniqueId) }
    suspend fun getCampaign(id: String): Result<Campaign> = apiCall { getApi().getCampaign(id) }
    suspend fun getDetectionRule(id: String): Result<DetectionRule> = apiCall { getApi().getDetectionRule(id) }
    suspend fun getVendor(id: String): Result<Vendor> = apiCall { getApi().getVendor(id) }
    suspend fun getProduct(id: String): Result<Product> = apiCall { getApi().getProduct(id) }
    suspend fun getTool(id: String): Result<Tool> = apiCall { getApi().getTool(id) }
    suspend fun getCountry(id: String): Result<Country> = apiCall { getApi().getCountry(id) }
    suspend fun getMitigation(id: String): Result<Mitigation> = apiCall { getApi().getMitigation(id) }

    suspend fun getReviewFeed(history: Boolean, search: String?, offset: Int, filters: Map<String, String>) = apiCall {
        val page = getApi().getReviewFeed(search, PAGE, offset, pending = true.takeUnless { history },
            mode = "apply".takeIf { history }, filters = filters)
        OffsetPage(page.rows, null, page.hasMore && page.nextOffset > offset, page.nextOffset)
    }

    suspend fun getReviewEntities(search: String?, offset: Int, filters: Map<String, String>) = apiCall {
        getApi().getReviewEntities(search, PAGE, offset, filters = mapOf("status" to "review") + filters).toOffsetPage(offset)
    }

    suspend fun getUnreviewedRelationships(search: String?, offset: Int, filters: Map<String, String>) = apiCall {
        getApi().getUnreviewedRelationships(search, PAGE, offset, filters = filters).toOffsetPage(offset)
    }

    suspend fun getRelationshipEvidence(id: String) = apiCall { getApi().getRelationshipEvidence(id) }

    suspend fun getRelationships(entityType: String, entityId: String, offset: Int = 0): Result<OffsetPage<EntityRelationship>> =
        apiCall { getApi().getRelationships(entityType, entityId, limit = 50, offset = offset).toOffsetPage(offset) }

    suspend fun getEntityNotes(entityType: String, entityId: String): Result<List<EntityNote>> =
        apiCall { getApi().getEntityNotes(entityType, entityId).items }

    suspend fun createEntityNote(entityType: String, entityId: String, title: String?, content: String): Result<EntityNote> =
        apiCall { getApi().createEntityNote(CreateEntityNoteRequest(entityType, entityId, title, content)) }

    suspend fun updateEntityNote(id: String, title: String?, content: String): Result<EntityNote> =
        apiCall { getApi().updateEntityNote(id, UpdateEntityNoteRequest(title, content)) }

    suspend fun deleteEntityNote(id: String): Result<Unit> = apiCall { getApi().deleteEntityNote(id).requireSuccess() }

    // WATCHLIST (per user)

    suspend fun getWatchlist(): Result<List<WatchlistItem>> = apiCall { getApi().getWatchlist() }

    /** [mode] is "watch", "mute", or null to remove the entity from both lists. */
    suspend fun setWatchMode(entityType: String, entityId: String, mode: String?): Result<Unit> = apiCall {
        if (mode == null) getApi().removeWatchlistEntry(entityType, entityId).requireSuccess()
        else getApi().setWatchlistEntry(WatchlistRequest(entityType, entityId, mode)).requireSuccess()
    }

    // SEARCH

    /** Only the first page carries entity groups: later pages ("Load more") keep the entities from page one, so they ask for the minimum instead of re-downloading up to 200 entities each time. */
    suspend fun searchUnified(query: String, offset: Int = 0, limit: Int = 20): Result<UnifiedSearchResponse> = apiCall {
        getApi().searchUnified(
            if (offset == 0) UnifiedSearchRequest(q = query, limit = limit, offset = offset)
            else UnifiedSearchRequest(q = query, limit = limit, offset = offset, entityLimit = 1, entityGroupLimit = 1)
        )
    }

    /** Articles for an entity profile: unified search with the type's field filter. Entities are skipped. */
    suspend fun searchEntries(query: String, offset: Int = 0, limit: Int = 20): Result<OffsetPage<EntryItem>> = apiCall {
        val res = getApi().searchUnified(
            UnifiedSearchRequest(q = query, limit = limit, offset = offset, entityLimit = 1, entityGroupLimit = 1)
        )
        val hits = res.entries.hits
        val total = res.entries.estimatedTotalHits
        OffsetPage(hits, total, hits.isNotEmpty() && offset + hits.size < total, offset + hits.size)
    }

    /** One page of a search's unread articles, for the background alerts. Without entities (entity_limit 0), plain text matches only the articles themselves, as the saved search's own unread count does. */
    suspend fun searchUnreadEntries(query: String, offset: Int, limit: Int): Result<OffsetPage<EntryItem>> = apiCall {
        val res = getApi().searchUnified(
            UnifiedSearchRequest(q = query, limit = limit, offset = offset, entityLimit = 0, entityGroupLimit = 1, hideRead = true)
        )
        val hits = res.entries.hits
        OffsetPage(hits, res.entries.estimatedTotalHits, hits.isNotEmpty() && offset + hits.size < res.entries.estimatedTotalHits, offset + hits.size)
    }

    suspend fun autocomplete(query: String): Result<List<SearchSuggestion>> = apiCall { getApi().autocomplete(query) }

    suspend fun getSavedSearches(): Result<List<SavedSearch>> = apiCall { getApi().getSavedSearches() }

    suspend fun createSavedSearch(name: String, query: String): Result<SavedSearch> = apiCall {
        getApi().createSavedSearch(CreateSavedSearchRequest(name = name, query = query))
    }

    suspend fun deleteSavedSearch(id: String): Result<Unit> = apiCall { getApi().deleteSavedSearch(id).requireSuccess() }

    companion object {
        const val PAGE = 30
        private const val HOUR_MS = 60 * 60 * 1000L

        private fun isoTimestamp(millis: Long): String =
            SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US)
                .apply { timeZone = TimeZone.getTimeZone("UTC") }
                .format(Date(millis))
    }
}

/** Reads either discover response shape: one feed object, or {"feeds": [...]}. Entries without a URL are dropped. */
internal fun parseDiscoveredFeeds(element: JsonElement, json: Json): List<DiscoveredFeed> {
    val obj = element as? JsonObject ?: return emptyList()
    val list = (obj["feeds"] as? JsonArray)
        ?.mapNotNull { runCatching { json.decodeFromJsonElement(DiscoveredFeed.serializer(), it) }.getOrNull() }
        ?: listOfNotNull(runCatching { json.decodeFromJsonElement(DiscoveredFeed.serializer(), obj) }.getOrNull())
    return list.filter { it.url.isNotBlank() }.distinctBy { it.url }
}

/** Bulk actions from the feed's selection mode. [value] is the flag each selected entry ends up with. */
enum class BulkAction(val serverAction: String, val value: Boolean) {
    READ("read", true),
    UNREAD("unread", false),
    STAR("star", true),
    UNSTAR("unstar", false),
    BOOKMARK("bookmark", true),
    UNBOOKMARK("unbookmark", false);

    val opposite: BulkAction
        get() = when (this) {
            READ -> UNREAD
            UNREAD -> READ
            STAR -> UNSTAR
            UNSTAR -> STAR
            BOOKMARK -> UNBOOKMARK
            UNBOOKMARK -> BOOKMARK
        }

    fun update(id: String, flag: Boolean): EntryFlagUpdate = when (this) {
        READ, UNREAD -> EntryFlagUpdate(id, isRead = flag)
        STAR, UNSTAR -> EntryFlagUpdate(id, isStarred = flag)
        BOOKMARK, UNBOOKMARK -> EntryFlagUpdate(id, isBookmarked = flag)
    }
}

/** A reading-list row as a list item. A story row opens the story reader, not one of its articles. */
internal fun com.example.intelfeed.data.model.ReadingListRow.toEntryItem(): EntryItem? = when {
    entry != null -> entry.copy(priorityScore = score ?: entry.priorityScore, awaitingStory = awaitingStory, listSection = section)
    thread != null -> {
        val key = thread.slug ?: thread.id
        key?.let {
            EntryItem(
                id = "thread:$it",
                title = thread.title ?: "Story",
                summary = thread.summary,
                publishedAt = thread.lastSeen,
                // The row's 0–10 score (the story's highest-scoring article), as the web badge shows it.
                priorityScore = score,
                isRead = thread.unreadCount == 0,
                thread = thread,
                listSection = section
            )
        }
    }
    else -> null
}
