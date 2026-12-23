package com.example.intelfeed.media

import android.app.PendingIntent
import android.content.Intent
import androidx.annotation.OptIn
import androidx.media3.common.AudioAttributes
import androidx.media3.common.C
import androidx.media3.common.MediaItem
import androidx.media3.common.Player
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.okhttp.OkHttpDataSource
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.source.DefaultMediaSourceFactory
import androidx.media3.session.MediaSession
import androidx.media3.session.MediaSessionService
import com.example.intelfeed.IntelFeedApplication
import com.example.intelfeed.MainActivity
import com.google.common.util.concurrent.Futures
import com.google.common.util.concurrent.ListenableFuture
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Plays podcasts, with the system's media notification and lock-screen controls, and keeps playing when the app is in the background. Saves the position to the server as it goes, so an episode can be picked up on the web player.
 *
 * The item's mediaId is the server's media id. [AudioPlayback] is the app's side of it.
 */
@OptIn(UnstableApi::class)
class PlaybackService : MediaSessionService() {

    private var session: MediaSession? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private val app get() = application as IntelFeedApplication

    override fun onCreate() {
        super.onCreate()
        val player = ExoPlayer.Builder(this)
            .setMediaSourceFactory(DefaultMediaSourceFactory(OkHttpDataSource.Factory { app.mediaHttpClient.newCall(it) }))
            // Pauses for calls and other players' sound, and when headphones are unplugged.
            .setAudioAttributes(AudioAttributes.Builder().setUsage(C.USAGE_MEDIA).setContentType(C.AUDIO_CONTENT_TYPE_SPEECH).build(), true)
            .setHandleAudioBecomingNoisy(true)
            .setWakeMode(C.WAKE_MODE_NETWORK)
            .setSeekBackIncrementMs(AudioPlayback.BACK_MS)
            .setSeekForwardIncrementMs(AudioPlayback.FORWARD_MS)
            .build()
        player.addListener(ProgressSaver(player))
        val open = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        session = MediaSession.Builder(this, player).setSessionActivity(open).setCallback(ItemResolver).build()
        scope.launch {
            while (isActive) {
                delay(SAVE_INTERVAL_MS)
                if (player.isPlaying) save(player.currentMediaItem, player.currentPosition)
            }
        }
    }

    override fun onGetSession(controllerInfo: MediaSession.ControllerInfo): MediaSession? = session

    override fun onDestroy() {
        session?.run {
            if (player.playbackState != Player.STATE_ENDED) save(player.currentMediaItem, player.currentPosition)
            player.release()
            release()
        }
        session = null
        scope.cancel()
        super.onDestroy()
    }

    /** Runs outside the service's own scope, so a save on the way out still goes through. */
    private fun save(item: MediaItem?, positionMs: Long) {
        val id = item?.mediaId?.takeIf { it.isNotEmpty() } ?: return
        val seconds = (positionMs / 1000).toInt()
        if (seconds > 0) app.launchInBackground { app.repository.savePlaybackPosition(id, seconds) }
    }

    private inner class ProgressSaver(private val player: Player) : Player.Listener {
        override fun onIsPlayingChanged(isPlaying: Boolean) {
            // The end is marked complete below; buffering is not a stop.
            if (!isPlaying && player.playbackState == Player.STATE_READY) save(player.currentMediaItem, player.currentPosition)
        }

        override fun onPlaybackStateChanged(playbackState: Int) {
            if (playbackState != Player.STATE_ENDED) return
            val id = player.currentMediaItem?.mediaId?.takeIf { it.isNotEmpty() } ?: return
            app.launchInBackground { app.repository.markPlaybackComplete(id) }
        }

        override fun onPositionDiscontinuity(old: Player.PositionInfo, new: Player.PositionInfo, reason: Int) {
            // Another episode was started before this one finished.
            if (reason == Player.DISCONTINUITY_REASON_REMOVE && old.mediaItem?.mediaId != new.mediaItem?.mediaId) save(old.mediaItem, old.positionMs)
        }
    }

    /** An item's address doesn't cross from the controller to the session, so it travels in the request metadata and is put back here. */
    private object ItemResolver : MediaSession.Callback {
        override fun onAddMediaItems(
            mediaSession: MediaSession,
            controller: MediaSession.ControllerInfo,
            mediaItems: MutableList<MediaItem>
        ): ListenableFuture<MutableList<MediaItem>> =
            Futures.immediateFuture(mediaItems.map { it.buildUpon().setUri(it.requestMetadata.mediaUri).build() }.toMutableList())
    }

    private companion object {
        /** As often as the web player. */
        const val SAVE_INTERVAL_MS = 30_000L
    }
}
