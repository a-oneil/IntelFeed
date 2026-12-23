package com.example.intelfeed.media

import android.content.ComponentName
import android.content.Context
import android.net.Uri
import androidx.core.content.ContextCompat
import androidx.media3.common.MediaItem
import androidx.media3.common.MediaMetadata
import androidx.media3.common.PlaybackException
import androidx.media3.common.Player
import androidx.media3.session.MediaController
import androidx.media3.session.SessionToken
import com.example.intelfeed.data.repository.IntelFeedRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

data class AudioTrack(val mediaId: String, val url: String, val title: String, val source: String?, val artworkUrl: String?)

data class AudioState(
    // The item loaded or loading. Null when nothing is.
    val mediaId: String? = null,
    val playing: Boolean = false,
    val loading: Boolean = false,
    val failed: Boolean = false,
    val positionMs: Long = 0,
    val durationMs: Long = 0,
    val speed: Float = 1f
)

/** The app's handle on [PlaybackService]: one per process, so an episode's controls show the same thing in whichever article screen is open. Call it from the main thread. */
class AudioPlayback(private val context: Context, private val repository: IntelFeedRepository) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val _state = MutableStateFlow(AudioState())
    val state: StateFlow<AudioState> = _state.asStateFlow()

    private var controller: MediaController? = null
    private var starting: Job? = null
    private var ticker: Job? = null

    /** Plays [track] from where it was left, or pauses and resumes it when it's already loaded. */
    fun toggle(track: AudioTrack) {
        val now = _state.value
        val player = controller
        if (now.mediaId == track.mediaId && !now.failed && player != null && player.currentMediaItem?.mediaId == track.mediaId) {
            when {
                player.playbackState == Player.STATE_ENDED -> { player.seekTo(0); player.play() }
                player.playWhenReady -> player.pause()
                else -> player.play()
            }
            return
        }
        // Still being started: a second tap changes nothing.
        if (now.mediaId == track.mediaId && now.loading) return
        starting?.cancel()
        _state.value = AudioState(mediaId = track.mediaId, loading = true, speed = now.speed)
        starting = scope.launch {
            val startSeconds = repository.getPlaybackPosition(track.mediaId).getOrDefault(0)
            val target = connect()
            if (target == null) {
                _state.update { it.copy(loading = false, failed = true) }
                return@launch
            }
            target.setMediaItem(track.toMediaItem(), startSeconds * 1000L)
            target.setPlaybackSpeed(now.speed)
            target.prepare()
            target.play()
        }
    }

    fun pause() {
        controller?.pause()
    }

    fun seekTo(positionMs: Long) {
        controller?.seekTo(positionMs)
        publish()
    }

    fun back() { controller?.seekBack() }

    fun forward() { controller?.seekForward() }

    fun nextSpeed() {
        val next = SPEEDS[(SPEEDS.indexOf(_state.value.speed) + 1) % SPEEDS.size]
        controller?.setPlaybackSpeed(next)
        _state.update { it.copy(speed = next) }
    }

    /** Ends playback, on sign-out. */
    fun stop() {
        starting?.cancel()
        controller?.run { stop(); clearMediaItems() }
        _state.value = AudioState()
    }

    private suspend fun connect(): MediaController? {
        controller?.takeIf { it.isConnected }?.let { return it }
        val future = MediaController.Builder(context, SessionToken(context, ComponentName(context, PlaybackService::class.java)))
            .setListener(object : MediaController.Listener {
                override fun onDisconnected(controller: MediaController) {
                    if (this@AudioPlayback.controller !== controller) return
                    this@AudioPlayback.controller = null
                    ticker?.cancel()
                    _state.value = AudioState(speed = _state.value.speed)
                }
            })
            .buildAsync()
        val connected = suspendCancellableCoroutine<MediaController?> { cont ->
            future.addListener({ cont.resume(runCatching { future.get() }.getOrNull()) }, ContextCompat.getMainExecutor(context))
            cont.invokeOnCancellation { MediaController.releaseFuture(future) }
        } ?: return null
        controller = connected
        connected.addListener(object : Player.Listener {
            override fun onEvents(player: Player, events: Player.Events) = publish()
            override fun onPlayerError(error: PlaybackException) = _state.update { it.copy(failed = true, playing = false, loading = false) }
        })
        return connected
    }

    private fun publish() {
        val player = controller ?: return
        val id = player.currentMediaItem?.mediaId ?: return
        // A different item is being started; its own state is already showing.
        if (id != _state.value.mediaId) return
        _state.update {
            it.copy(
                playing = player.isPlaying,
                loading = player.playWhenReady && player.playbackState == Player.STATE_BUFFERING,
                failed = player.playerError != null,
                positionMs = player.currentPosition.coerceAtLeast(0),
                durationMs = player.duration.coerceAtLeast(0),
                speed = player.playbackParameters.speed
            )
        }
        if (!player.isPlaying) ticker?.cancel()
        else if (ticker?.isActive != true) ticker = scope.launch {
            while (true) {
                delay(500)
                _state.update { it.copy(positionMs = controller?.currentPosition ?: it.positionMs) }
            }
        }
    }

    private fun AudioTrack.toMediaItem(): MediaItem = MediaItem.Builder()
        .setMediaId(mediaId)
        .setRequestMetadata(MediaItem.RequestMetadata.Builder().setMediaUri(Uri.parse(url)).build())
        .setMediaMetadata(
            MediaMetadata.Builder()
                .setTitle(title)
                .setArtist(source)
                .setArtworkUri(artworkUrl?.let(Uri::parse))
                .build()
        )
        .build()

    companion object {
        const val BACK_MS = 15_000L
        const val FORWARD_MS = 30_000L
        val SPEEDS = listOf(1f, 1.25f, 1.5f, 2f, 0.75f)
    }
}
