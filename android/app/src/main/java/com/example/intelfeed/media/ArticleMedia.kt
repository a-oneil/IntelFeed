package com.example.intelfeed.media

import com.example.intelfeed.data.model.EntryDetail
import com.example.intelfeed.data.model.EntryMedia
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

/** Media attached to an article: something to play, or a photo. Plain Kotlin, unit-tested. */
sealed interface ArticleMedia {
    /** A podcast episode or other sound file. [mediaId] is the server's id, which the listening position is saved under. */
    data class Audio(val mediaId: String, val url: String, val durationSeconds: Int?) : ArticleMedia

    /** A video file, played in the article. */
    data class Video(val url: String, val thumbnailUrl: String?) : ArticleMedia

    /** A Telegram photo. */
    data class Photo(val url: String) : ArticleMedia

    /** A YouTube video: opened in the YouTube app or the browser. */
    data class YouTube(val videoId: String) : ArticleMedia {
        val watchUrl get() = "https://www.youtube.com/watch?v=$videoId"
        val thumbnailUrl get() = "https://i.ytimg.com/vi/$videoId/hqdefault.jpg"
    }

    companion object {
        private val VIDEO_ID = Regex("[A-Za-z0-9_-]{6,20}")

        /** The media of [detail], each item once. Left out: documents, and a photo that is already the article's lead image. */
        fun of(detail: EntryDetail, serverUrl: String?): List<ArticleMedia> {
            val items = detail.media.mapNotNull { of(it, serverUrl) }
            // A YouTube entry's own address is the video, also when it has no media record.
            val own = if (detail.feedType == "youtube") youTubeId(detail.url)?.let(::YouTube) else null
            val lead = absoluteUrl(detail.imageUrl, serverUrl)
            return (listOfNotNull(own) + items).distinct().filterNot { it is Photo && it.url == lead }
        }

        private fun of(media: EntryMedia, serverUrl: String?): ArticleMedia? {
            val url = absoluteUrl(media.url, serverUrl) ?: return null
            return when (media.mediaType) {
                "audio" -> media.id?.let { Audio(it, url, media.durationSeconds?.takeIf { s -> s > 0 }) }
                // A YouTube page is not a video file.
                "video" -> if (isYouTube(url)) youTubeId(url)?.let(::YouTube) else Video(url, absoluteUrl(media.thumbnailUrl, serverUrl))
                "photo" -> Photo(url)
                else -> null
            }
        }

        /** The server gives its own files as paths ("/api/telegram-media/…"). Null for anything that isn't http(s). */
        fun absoluteUrl(url: String?, serverUrl: String?): String? {
            val raw = url?.trim().orEmpty()
            val full = if (raw.startsWith("/") && !raw.startsWith("//")) serverUrl?.trimEnd('/')?.plus(raw) else raw
            return full?.toHttpUrlOrNull()?.toString()
        }

        private fun isYouTube(url: String): Boolean {
            val host = url.toHttpUrlOrNull()?.host ?: return false
            return host == "youtu.be" || listOf("youtube.com", "youtube-nocookie.com").any { host == it || host.endsWith(".$it") }
        }

        /** The video id from a watch, short, embed, shorts or live address. */
        fun youTubeId(url: String?): String? {
            val parsed = url?.toHttpUrlOrNull()?.takeIf { isYouTube(it.toString()) } ?: return null
            val path = parsed.pathSegments
            val id = when {
                parsed.host == "youtu.be" -> path.firstOrNull()
                path.firstOrNull() in setOf("embed", "shorts", "live", "v") -> path.getOrNull(1)
                else -> parsed.queryParameter("v")
            }
            return id?.takeIf { VIDEO_ID.matches(it) }
        }

        /** 3725 → "1:02:05", 65 → "1:05". */
        fun clock(totalSeconds: Long): String {
            val s = totalSeconds.coerceAtLeast(0)
            val tail = "%02d".format(java.util.Locale.US, s % 60)
            return if (s >= 3600) "${s / 3600}:${"%02d".format(java.util.Locale.US, s % 3600 / 60)}:$tail" else "${s / 60}:$tail"
        }
    }
}
