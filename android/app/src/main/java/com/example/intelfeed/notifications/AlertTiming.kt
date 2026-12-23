package com.example.intelfeed.notifications

import com.example.intelfeed.data.model.EntryItem
import com.example.intelfeed.util.DateUtils

/** Decides whether an entry is new since the last background check, and recent enough to alert. Plain Kotlin, unit-tested. */
object AlertTiming {

    /** The oldest an article may be, by publish date, and still alert. */
    const val MAX_ALERT_AGE_MS = 48 * 3600_000L

    /**
     * Whether [entry] was published recently enough to alert. The publish date decides, not the ingest time: an old article can reach the server late, or score higher long after it came out. A story row's publish date is its newest article's. An entry without a publish date goes by its ingest time, and one with neither counts as recent.
     */
    fun isRecent(entry: EntryItem, nowMs: Long = System.currentTimeMillis()): Boolean {
        val published = DateUtils.parseIsoMillis(entry.publishedAt).takeIf { it > 0L } ?: DateUtils.parseIsoMillis(entry.createdAt)
        return published <= 0L || nowMs - published <= MAX_ALERT_AGE_MS
    }

    /** When [entry] reached the server: the later of its publish and ingest times. Feeds are polled, so most articles arrive well after their publish time; comparing the publish time alone with the last 15-minute check would skip them. */
    fun arrivedAtMs(entry: EntryItem): Long =
        maxOf(DateUtils.parseIsoMillis(entry.publishedAt), DateUtils.parseIsoMillis(entry.createdAt))
}
