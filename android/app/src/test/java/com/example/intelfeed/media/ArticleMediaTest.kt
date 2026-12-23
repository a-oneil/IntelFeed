package com.example.intelfeed.media

import com.example.intelfeed.data.model.EntryDetail
import com.example.intelfeed.data.network.ApiJson
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ArticleMediaTest {
    private val server = "https://intel.example"

    private fun detail(feedType: String, url: String, media: String) = ApiJson.json.decodeFromString(
        EntryDetail.serializer(), """{"id":"e","title":"t","feed_type":"$feedType","url":"$url","media":[$media]}"""
    )

    @Test fun aPodcastEpisodeIsAudio() {
        val d = detail("podcast", "https://show.example/1", """{"id":"m1","media_type":"audio","url":"https://pdst.fm/a.mp3","thumbnail_url":null,"duration_seconds":1800}""")
        assertEquals(listOf(ArticleMedia.Audio("m1", "https://pdst.fm/a.mp3", 1800)), ArticleMedia.of(d, server))
    }

    @Test fun aYouTubeEntryIsOneVideoNotAVideoFile() {
        val d = detail("youtube", "https://www.youtube.com/watch?v=dQw4w9WgXcQ", """{"id":"m1","media_type":"video","url":"https://www.youtube.com/watch?v=dQw4w9WgXcQ"}""")
        assertEquals(listOf(ArticleMedia.YouTube("dQw4w9WgXcQ")), ArticleMedia.of(d, server))
    }

    @Test fun aTelegramVideoIsReadFromTheServer() {
        val d = detail("telegram", "https://t.me/c/1", """{"id":"m1","media_type":"video","url":"/api/telegram-media/-100/5.mp4","thumbnail_url":"/api/telegram-media/-100/5.thumb.jpg"}""")
        assertEquals(
            listOf(ArticleMedia.Video("$server/api/telegram-media/-100/5.mp4", "$server/api/telegram-media/-100/5.thumb.jpg")),
            ArticleMedia.of(d, "$server/")
        )
    }

    @Test fun documentsAndOddAddressesAreLeftOut() {
        val d = detail(
            "telegram", "https://t.me/c/1",
            """{"id":"2","media_type":"document","url":"/api/telegram-media/-1/2.pdf"},
               {"id":"3","media_type":"audio","url":"file:///data/x.mp3"},{"id":"4","media_type":"audio","url":null}"""
        )
        assertEquals(emptyList<ArticleMedia>(), ArticleMedia.of(d, server))
    }

    @Test fun aTelegramPhotoIsShownUnlessItIsTheLeadImage() {
        val d = detail("telegram", "https://t.me/c/1", """{"id":"1","media_type":"photo","url":"/api/telegram-media/-1/1.jpg"}""")
        assertEquals(listOf(ArticleMedia.Photo("$server/api/telegram-media/-1/1.jpg")), ArticleMedia.of(d, server))
        assertEquals(emptyList<ArticleMedia>(), ArticleMedia.of(d.copy(imageUrl = "/api/telegram-media/-1/1.jpg"), server))
    }

    @Test fun youTubeIdsComeFromEveryAddressForm() {
        listOf("https://youtu.be/abcDEF12345?t=3", "https://www.youtube.com/embed/abcDEF12345", "https://m.youtube.com/shorts/abcDEF12345", "https://www.youtube.com/watch?t=1&v=abcDEF12345")
            .forEach { assertEquals(it, "abcDEF12345", ArticleMedia.youTubeId(it)) }
        assertNull(ArticleMedia.youTubeId("https://notyoutube.com/watch?v=abcDEF12345"))
        assertNull(ArticleMedia.youTubeId("https://www.youtube.com/@channel"))
    }

    @Test fun clockShowsHoursOnlyWhenThereAreSome() {
        assertEquals("1:05", ArticleMedia.clock(65))
        assertEquals("1:02:05", ArticleMedia.clock(3725))
    }
}
