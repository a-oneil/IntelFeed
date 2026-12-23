package com.example.intelfeed.notifications

import com.example.intelfeed.data.model.RansomwareDisclosure
import com.example.intelfeed.util.DateUtils

/** Decides which watched leak-site postings notify. Plain Kotlin, unit-tested. */
object DisclosureAlerts {

    /** Postings that get their own notification in one check; the rest are counted in one more. */
    const val MAX_ALERTS = 3

    /** Notification id of the "N more" summary. */
    const val SUMMARY_ID = 9997

    data class Plan(
        /** One notification each, newest first. */
        val alerts: List<RansomwareDisclosure>,
        /** New postings beyond [alerts], reported as a single count. */
        val more: Int,
        /** Keys to remember as notified: every new posting, counted or shown. */
        val record: List<String>
    )

    fun key(disclosure: RansomwareDisclosure) = "rw:${disclosure.id}"

    /** When the posting reached the server. An older server sends no created_at, so the leak site's date stands in. */
    fun arrivedAtMs(disclosure: RansomwareDisclosure): Long =
        DateUtils.parseIsoMillis(disclosure.createdAt).takeIf { it > 0L } ?: DateUtils.parseIsoMillis(disclosure.postedAt)

    /** [items] is the watched list, newest first. A posting is new when it arrived after [lastSyncMs] and has not notified before. */
    fun plan(items: List<RansomwareDisclosure>, lastSyncMs: Long, notified: Set<String>, maxAlerts: Int = MAX_ALERTS): Plan {
        val fresh = items
            .filter { arrivedAtMs(it) > lastSyncMs && key(it) !in notified }
            .distinctBy { it.id }
        return Plan(alerts = fresh.take(maxAlerts), more = (fresh.size - maxAlerts).coerceAtLeast(0), record = fresh.map(::key))
    }

    fun title(disclosure: RansomwareDisclosure): String =
        "Leak-site hit: ${disclosure.victimName.ifBlank { "An organization" }}"

    fun message(disclosure: RansomwareDisclosure): String {
        val posted = disclosure.groupName?.takeIf { it.isNotBlank() }?.let { "Posted by $it." } ?: "Posted on a leak site."
        val reason = disclosure.watchReason?.takeIf { it.isNotBlank() }?.let { " Matched your $it." } ?: ""
        return posted + reason
    }
}
