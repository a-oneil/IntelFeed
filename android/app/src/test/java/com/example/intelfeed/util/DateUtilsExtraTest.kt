package com.example.intelfeed.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.util.TimeZone

class DateUtilsExtraTest {
    private val utc = TimeZone.getTimeZone("UTC")
    // 2026-09-22T12:00:00Z
    private val now = 1_790_078_400_000L

    @Test
    fun decimalEpochSecondsFromSearchHitsParse() {
        // One hour before "now", sent as a decimal the way search hits do.
        assertEquals("1h ago", DateUtils.formatRelativeTime("1790074800.0", now))
    }

    @Test
    fun dayLabels() {
        assertEquals("Today", DateUtils.dayLabel("2026-09-22T01:00:00Z", now, utc))
        assertEquals("Yesterday", DateUtils.dayLabel("2026-09-21T23:00:00Z", now, utc))
        assertEquals("Friday, Sep 18", DateUtils.dayLabel("2026-09-18T10:00:00Z", now, utc))
        assertEquals("Sep 1", DateUtils.dayLabel("2026-09-01T10:00:00Z", now, utc))
        assertEquals("Dec 30, 2025", DateUtils.dayLabel("2025-12-30T10:00:00Z", now, utc))
        assertEquals("", DateUtils.dayLabel(null, now, utc))
    }

    @Test
    fun readingTime() {
        assertNull(DateUtils.readingMinutes(100))
        assertEquals(1, DateUtils.readingMinutes(200))
        assertEquals(12, DateUtils.readingMinutes(2555))
    }

    @Test
    fun olderTimestampShowsItsLocalDayButABareDateDoesNotMove() {
        val march29 = 1711713600000L // 2024-03-29T12:00Z
        val newYork = TimeZone.getTimeZone("America/New_York")
        // 03:00 UTC on Mar 10 is still the evening of Mar 9 in New York.
        assertEquals("Mar 9", DateUtils.formatRelativeTime("2024-03-10T03:00:00Z", march29, newYork))
        assertEquals("Mar 10", DateUtils.formatRelativeTime("2024-03-10T03:00:00Z", march29, TimeZone.getTimeZone("UTC")))
        assertEquals("Mar 10", DateUtils.formatRelativeTime("2024-03-10", march29, newYork))
    }

    @Test
    fun dayDividerLabelAddsTheDateToTodayAndYesterday() {
        assertEquals("Today · Wed 9 Dec", DateUtils.dayDividerLabel("Today", "2026-12-09", java.util.Locale.UK))
        assertEquals("Yesterday · Tue 8 Dec", DateUtils.dayDividerLabel("Yesterday", "2026-12-08", java.util.Locale.UK))
        assertEquals("Thursday, Dec 3", DateUtils.dayDividerLabel("Thursday, Dec 3", "2026-12-03", java.util.Locale.UK))
        assertEquals("Today", DateUtils.dayDividerLabel("Today", "not a day", java.util.Locale.UK))
    }

    @Test
    fun monthYearAndCalendarDayLabels() {
        assertEquals("Mar 2026", DateUtils.monthYear("2026-03-05", java.util.Locale.US))
        assertEquals("Mar 2026", DateUtils.monthYear("2026-03-05T10:00:00Z", java.util.Locale.US))
        assertEquals("unknown", DateUtils.monthYear("unknown", java.util.Locale.US))
        val noon = java.util.Calendar.getInstance().apply { clear(); set(2026, 11, 9, 12, 0) }.timeInMillis
        assertEquals("Today", DateUtils.calendarDayLabel("2026-12-09", noon, java.util.Locale.US))
        assertEquals("Yesterday", DateUtils.calendarDayLabel("2026-12-08", noon, java.util.Locale.US))
        assertEquals("Mar 5", DateUtils.calendarDayLabel("2026-03-05", noon, java.util.Locale.US))
        assertEquals("Mar 5, 2025", DateUtils.calendarDayLabel("2025-03-05", noon, java.util.Locale.US))
    }
}
