package com.example.intelfeed

import android.graphics.Bitmap
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.ComposeContentTestRule
import androidx.compose.ui.test.onRoot
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import java.util.concurrent.CopyOnWriteArrayList

/** A stand-in IntelFeed server the installed app is signed in to. Run on an emulator only: it replaces the app's session. */
class FakeServer(private val answer: (RecordedRequest) -> MockResponse?) {
    data class Call(val line: String, val token: String?, val body: String)

    val calls = CopyOnWriteArrayList<Call>()
    val app: IntelFeedApplication = ApplicationProvider.getApplicationContext()
    private val server = MockWebServer()
    val url: String get() = server.url("/").toString().trimEnd('/')

    init {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                calls += Call("${request.method} ${request.path}", request.getHeader("Authorization"), request.body.clone().readUtf8())
                return answer(request) ?: MockResponse().setResponseCode(404)
            }
        }
        server.start()
        runBlocking {
            app.authPreferences.setServerUrl(url)
            app.authPreferences.saveAuthTokens("test-token", null, "tester")
        }
    }

    fun called(prefix: String) = calls.filter { it.line.startsWith(prefix) }

    fun stop() = server.shutdown()

    companion object {
        fun json(body: String, code: Int = 200): MockResponse =
            MockResponse().setResponseCode(code).setHeader("Content-Type", "application/json").setBody(body)
    }
}

/** Saves what the screen shows to the app's external files folder, for looking at after a run. */
fun ComposeContentTestRule.screenshot(name: String) {
    val app: IntelFeedApplication = ApplicationProvider.getApplicationContext()
    val bitmap = onRoot().captureToImage().asAndroidBitmap()
    java.io.File(app.getExternalFilesDir(null), "$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
}
