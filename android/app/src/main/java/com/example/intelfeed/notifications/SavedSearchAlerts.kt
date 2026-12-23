package com.example.intelfeed.notifications

import com.example.intelfeed.data.model.EntryItem
import com.example.intelfeed.data.repository.OffsetPage

/**
 * Finds a saved search's new matches. Plain Kotlin, unit-tested.
 *
 * A match is new when it hasn't been seen before, not when it arrived after the last check: search results carry no arrival time, and an article can start matching late, once it is indexed or its entities are extracted.
 */
object SavedSearchAlerts {

    /** Results per request. Each one carries the article's text, so pages stay small. */
    const val PAGE_SIZE = 20

    /** The most pages one check reads per search. After the first check the scan normally ends on page one. */
    const val MAX_PAGES = 10

    /** [matches]: unread, recent and not seen before, newest first. [record]: the keys to remember, whether or not anything alerts. */
    data class Outcome(val matches: List<EntryItem>, val record: List<String>)

    /** [query] ordered newest first. The brackets keep an OR in it from splitting off the sort, and an unclosed quote is closed, as the server does. A sort of its own is overridden: the last one wins. */
    fun newestFirst(query: String): String {
        val closed = if (query.count { it == '"' } % 2 == 1) "$query\"" else query
        return "($closed) sort:newest"
    }

    /** Marks a search as checked before. Holds the query, so editing it starts over. */
    fun searchKey(searchId: String, query: String): String = "s:$searchId:${query.hashCode()}"

    /** Marks an article as seen by a saved search. Separate from "e:", which means it has alerted. */
    fun matchKey(entryId: String): String = "m:$entryId"

    /**
     * Reads the search newest first through [fetch] (one page at an offset) until an article too old to alert or a page with nothing new. The first check of a search only records what already matches, so a new search doesn't alert for its existing results. Null when a page failed, so the whole search is tried again.
     */
    suspend fun check(
        searchId: String,
        query: String,
        known: Set<String>,
        nowMs: Long,
        fetch: suspend (offset: Int) -> Result<OffsetPage<EntryItem>>
    ): Outcome? {
        val searchKey = searchKey(searchId, query)
        val baseline = searchKey !in known
        val fresh = LinkedHashMap<String, EntryItem>()
        var offset = 0
        for (pageNo in 1..MAX_PAGES) {
            val page = fetch(offset).getOrNull() ?: return null
            val new = page.items.filter {
                !it.isRead && AlertTiming.isRecent(it, nowMs) && it.id !in fresh && matchKey(it.id) !in known && "e:${it.id}" !in known
            }
            new.forEach { fresh[it.id] = it }
            if (!page.hasMore || page.items.any { !AlertTiming.isRecent(it, nowMs) }) break
            if (new.isEmpty() && !baseline) break
            offset = page.nextOffset
        }
        // The search's own key is recorded again each time, so it never ages out of the capped record while the search exists.
        val record = listOf(searchKey) + fresh.keys.map(::matchKey)
        return Outcome(if (baseline) emptyList() else fresh.values.toList(), record)
    }
}
