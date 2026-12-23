package com.example.intelfeed.media

import androidx.compose.foundation.layout.padding
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.intelfeed.FakeServer
import com.example.intelfeed.data.model.EntryDetail
import com.example.intelfeed.data.network.ApiJson
import com.example.intelfeed.screenshot
import com.example.intelfeed.theme.IntelFeedTheme
import com.example.intelfeed.ui.reader.ArticleMediaSection
import okhttp3.mockwebserver.MockResponse
import okio.Buffer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Real playback through PlaybackService and the reader's cards, against a stand-in server. */
@RunWith(AndroidJUnit4::class)
class ArticleMediaPlaybackTest {
    @get:Rule val compose = createComposeRule()

    private var savedPosition = "null"
    private val server = FakeServer { request ->
        val path = request.path.orEmpty()
        when {
            path.endsWith("/progress") && request.method == "GET" -> FakeServer.json(savedPosition)
            path.startsWith("/api/playback/") -> FakeServer.json("""{"message":"ok"}""")
            path.endsWith(".wav") -> file(silence(seconds = 12), "audio/wav")
            path.endsWith(".mp4") -> file(InstrumentationRegistry.getInstrumentation().context.assets.open("clip.mp4").readBytes(), "video/mp4")
            else -> null
        }
    }

    @After fun tearDown() {
        InstrumentationRegistry.getInstrumentation().runOnMainSync { server.app.audioPlayback.stop() }
        server.stop()
    }

    private fun file(bytes: ByteArray, type: String) = MockResponse().setHeader("Content-Type", type).setBody(Buffer().write(bytes))

    private fun silence(seconds: Int): ByteArray {
        val rate = 8000
        val data = rate * 2 * seconds
        return ByteBuffer.allocate(44 + data).order(ByteOrder.LITTLE_ENDIAN)
            .put("RIFF".toByteArray()).putInt(36 + data).put("WAVEfmt ".toByteArray()).putInt(16)
            .putShort(1).putShort(1).putInt(rate).putInt(rate * 2).putShort(2).putShort(16)
            .put("data".toByteArray()).putInt(data).array()
    }

    private fun show(feedType: String, media: String) {
        val detail = ApiJson.json.decodeFromString(EntryDetail.serializer(), """{"id":"e","title":"Episode 12","feed_title":"A show","feed_type":"$feedType","media":[$media]}""")
        compose.setContent { IntelFeedTheme { ArticleMediaSection(detail, server.url, isCurrent = true, onPlay = {}, modifier = Modifier.padding(16.dp)) } }
    }

    private fun waitForButton(name: String) =
        compose.waitUntil(15_000) { compose.onAllNodesWithContentDescription(name).fetchSemanticsNodes().isNotEmpty() }

    private val state get() = server.app.audioPlayback.state.value

    @Test fun aPodcastResumesPausesAndSavesItsPosition() {
        savedPosition = """{"position_seconds":4,"is_completed":false}"""
        show("podcast", """{"id":"m1","media_type":"audio","url":"${server.url}/files/ep.wav","duration_seconds":12}""")
        compose.onNodeWithContentDescription("Play audio").performClick()
        waitForButton("Pause")
        compose.waitUntil(5_000) { state.positionMs > 4_500 }
        compose.screenshot("podcast-playing")
        // A feed's own file host never gets the session token.
        assertNull(server.called("GET /files/ep.wav").first().token)

        compose.onNodeWithContentDescription("Pause").performClick()
        waitForButton("Play audio")
        compose.waitUntil(5_000) { server.called("PUT /api/playback/m1/progress").isNotEmpty() }
        assertTrue(server.called("PUT /api/playback/m1/progress").last().body.contains(Regex("\"position_seconds\":[45678]")))
    }

    @Test fun aPodcastPlayedToTheEndIsMarkedComplete() {
        savedPosition = """{"position_seconds":10,"is_completed":false}"""
        show("podcast", """{"id":"m2","media_type":"audio","url":"${server.url}/files/ep.wav","duration_seconds":12}""")
        compose.onNodeWithContentDescription("Play audio").performClick()
        compose.waitUntil(20_000) { server.called("PUT /api/playback/m2/complete").isNotEmpty() }
    }

    @Test fun telegramAudioIsFetchedWithTheSession() {
        show("telegram", """{"id":"m3","media_type":"audio","url":"/api/telegram-media/-100/7.wav"}""")
        compose.onNodeWithContentDescription("Play audio").performClick()
        waitForButton("Pause")
        assertEquals("Bearer test-token", server.called("GET /api/telegram-media/").first().token)
    }

    @Test fun aMissingFileSaysSo() {
        show("podcast", """{"id":"m4","media_type":"audio","url":"${server.url}/files/gone.mp3"}""")
        compose.onNodeWithContentDescription("Play audio").performClick()
        compose.waitUntil(20_000) { state.failed }
        compose.onNodeWithText("Couldn't play this audio. Tap play to try again.").assertIsDisplayed()
    }

    @Test fun aTelegramVideoPlaysInTheArticle() {
        show("telegram", """{"id":"m5","media_type":"video","url":"/api/telegram-media/-100/8.mp4"}""")
        compose.onNodeWithContentDescription("Play video").performClick()
        compose.waitUntil(15_000) { server.called("GET /api/telegram-media/-100/8.mp4").isNotEmpty() }
        assertEquals("Bearer test-token", server.called("GET /api/telegram-media/").first().token)
        Thread.sleep(2_000)
        compose.screenshot("video-playing")
        // A failure would have put the poster back.
        assertTrue(compose.onAllNodesWithContentDescription("Play video").fetchSemanticsNodes().isEmpty())
    }
}
