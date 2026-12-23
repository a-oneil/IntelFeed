package com.example.intelfeed.ui.reader

import androidx.annotation.OptIn
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Forward30
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Replay
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.media3.common.AudioAttributes
import androidx.media3.common.C
import androidx.media3.common.MediaItem
import androidx.media3.common.PlaybackException
import androidx.media3.common.Player
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.okhttp.OkHttpDataSource
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.source.DefaultMediaSourceFactory
import androidx.media3.ui.PlayerView
import coil.compose.AsyncImage
import com.example.intelfeed.IntelFeedApplication
import com.example.intelfeed.data.model.EntryDetail
import com.example.intelfeed.media.ArticleMedia
import com.example.intelfeed.media.AudioTrack
import com.example.intelfeed.theme.CyberAmber
import com.example.intelfeed.theme.CyberBlue
import com.example.intelfeed.theme.SlateDark700
import com.example.intelfeed.theme.TextMuted
import com.example.intelfeed.theme.TextPrimary
import com.example.intelfeed.theme.TextSecondary
import com.example.intelfeed.ui.components.CardSurface
import com.example.intelfeed.util.ExternalLinks

/** The article's media: podcast audio, video files, YouTube videos and Telegram photos. Shows nothing when it has none. [isCurrent]: the page is the one on screen. [onPlay] runs before anything starts. */
@Composable
fun ArticleMediaSection(detail: EntryDetail, serverUrl: String?, isCurrent: Boolean, onPlay: () -> Unit, modifier: Modifier = Modifier) {
    val media = remember(detail.id, detail.media, serverUrl) { ArticleMedia.of(detail, serverUrl) }
    if (media.isEmpty()) return
    val context = LocalContext.current
    Column(modifier, verticalArrangement = Arrangement.spacedBy(10.dp)) {
        media.forEach { item ->
            when (item) {
                is ArticleMedia.Audio -> AudioCard(item, detail, serverUrl, onPlay)
                is ArticleMedia.Video -> VideoCard(item, isCurrent, onPlay)
                is ArticleMedia.Photo -> AsyncImage(
                    item.url,
                    contentDescription = "Photo",
                    contentScale = ContentScale.FillWidth,
                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp))
                )
                is ArticleMedia.YouTube -> Poster(item.thumbnailUrl, "Play on YouTube", caption = "Opens in YouTube") {
                    onPlay()
                    ExternalLinks.openInBrowser(context, item.watchUrl)
                }
            }
        }
    }
}

@Composable
private fun AudioCard(audio: ArticleMedia.Audio, detail: EntryDetail, serverUrl: String?, onPlay: () -> Unit) {
    val playback = (LocalContext.current.applicationContext as IntelFeedApplication).audioPlayback
    val shared by playback.state.collectAsStateWithLifecycle()
    // Another episode may be the one loaded.
    val state = shared.takeIf { it.mediaId == audio.mediaId }
    val durationMs = state?.durationMs?.takeIf { it > 0 } ?: ((audio.durationSeconds ?: 0) * 1000L)
    var dragging by remember { mutableStateOf(false) }
    var dragTo by remember { mutableFloatStateOf(0f) }
    val positionMs = if (dragging) dragTo.toLong() else state?.positionMs ?: 0L

    CardSurface {
        Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(
                    onClick = {
                        if (state?.playing != true) onPlay()
                        playback.toggle(
                            AudioTrack(
                                mediaId = audio.mediaId,
                                url = audio.url,
                                title = detail.translatedTitle?.takeIf { it.isNotBlank() } ?: detail.title,
                                source = detail.feedTitle,
                                // Only a public picture: the system loads it without the session token.
                                artworkUrl = detail.imageUrl?.takeIf { it.startsWith("https://") && (serverUrl == null || !it.startsWith(serverUrl)) }
                            )
                        )
                    },
                    modifier = Modifier.size(48.dp).background(CyberBlue.copy(alpha = 0.16f), CircleShape)
                ) {
                    when {
                        state?.loading == true -> CircularProgressIndicator(Modifier.size(22.dp), color = CyberBlue, strokeWidth = 2.dp)
                        state?.playing == true -> Icon(Icons.Default.Pause, contentDescription = "Pause", tint = CyberBlue)
                        else -> Icon(Icons.Default.PlayArrow, contentDescription = "Play audio", tint = CyberBlue)
                    }
                }
                Column(Modifier.weight(1f).padding(start = 12.dp)) {
                    Text(if (detail.feedType == "podcast") "Episode audio" else "Audio", fontSize = 14.sp, color = TextPrimary)
                    Text(
                        when {
                            state?.failed == true -> "Couldn't play this audio. Tap play to try again."
                            state != null && durationMs > 0 -> "${ArticleMedia.clock(positionMs / 1000)} / ${ArticleMedia.clock(durationMs / 1000)}"
                            state != null -> ArticleMedia.clock(positionMs / 1000)
                            durationMs > 0 -> ArticleMedia.clock(durationMs / 1000)
                            else -> "Not played yet"
                        },
                        fontSize = 12.sp,
                        color = if (state?.failed == true) CyberAmber else TextMuted
                    )
                }
                if (state != null && !state.failed) {
                    IconButton(onClick = playback::back) { Icon(Icons.Default.Replay, contentDescription = "Back 15 seconds", tint = TextSecondary) }
                    IconButton(onClick = playback::forward) { Icon(Icons.Default.Forward30, contentDescription = "Forward 30 seconds", tint = TextSecondary) }
                    TextButton(onClick = playback::nextSpeed, modifier = Modifier.semantics { contentDescription = "Playback speed ${state.speed}" }) {
                        Text("${state.speed.toString().removeSuffix(".0")}×", color = TextSecondary)
                    }
                }
            }
            if (state != null && !state.failed && durationMs > 0) {
                Slider(
                    value = positionMs.toFloat().coerceIn(0f, durationMs.toFloat()),
                    onValueChange = { dragging = true; dragTo = it },
                    onValueChangeFinished = { playback.seekTo(dragTo.toLong()); dragging = false },
                    valueRange = 0f..durationMs.toFloat(),
                    colors = SliderDefaults.colors(thumbColor = CyberBlue, activeTrackColor = CyberBlue, inactiveTrackColor = SlateDark700),
                    modifier = Modifier.semantics { contentDescription = "Position" }
                )
            }
        }
    }
}

@Composable
private fun VideoCard(video: ArticleMedia.Video, isCurrent: Boolean, onPlay: () -> Unit) {
    var open by remember(video.url) { mutableStateOf(false) }
    var failed by remember(video.url) { mutableStateOf(false) }
    if (open) VideoPlayer(video.url, isCurrent, onFailed = { open = false; failed = true })
    else Poster(video.thumbnailUrl, "Play video", caption = if (failed) "Couldn't play this video. Tap to try again." else null) {
        onPlay()
        failed = false
        open = true
    }
}

/** Plays a video file in the article. Lives only while shown, and pauses when the page or the app leaves the screen. */
@OptIn(UnstableApi::class)
@Composable
private fun VideoPlayer(url: String, isCurrent: Boolean, onFailed: () -> Unit) {
    val context = LocalContext.current
    val app = context.applicationContext as IntelFeedApplication
    val player = remember(url) {
        ExoPlayer.Builder(context)
            .setMediaSourceFactory(DefaultMediaSourceFactory(OkHttpDataSource.Factory { app.mediaHttpClient.newCall(it) }))
            .setAudioAttributes(AudioAttributes.Builder().setUsage(C.USAGE_MEDIA).setContentType(C.AUDIO_CONTENT_TYPE_MOVIE).build(), true)
            .setHandleAudioBecomingNoisy(true)
            .build()
            .apply {
                setMediaItem(MediaItem.fromUri(url))
                prepare()
                playWhenReady = true
            }
    }
    DisposableEffect(player) {
        val listener = object : Player.Listener {
            override fun onPlayerError(error: PlaybackException) = onFailed()
        }
        player.addListener(listener)
        onDispose { player.removeListener(listener); player.release() }
    }
    LaunchedEffect(isCurrent) { if (!isCurrent) player.pause() }
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { player.pause() }
    AndroidView(
        factory = { PlayerView(it).apply { setShowNextButton(false); setShowPreviousButton(false) } },
        update = { it.player = player },
        onRelease = { it.player = null },
        modifier = Modifier.fillMaxWidth().aspectRatio(16f / 9f).clip(RoundedCornerShape(10.dp)).background(Color.Black)
    )
}

@Composable
private fun Poster(imageUrl: String?, label: String, caption: String?, onClick: () -> Unit) {
    Column {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier.fillMaxWidth().aspectRatio(16f / 9f).clip(RoundedCornerShape(10.dp)).background(SlateDark700)
                .clickable(onClickLabel = label, onClick = onClick)
        ) {
            if (imageUrl != null) AsyncImage(imageUrl, contentDescription = null, contentScale = ContentScale.Crop, modifier = Modifier.matchParentSize())
            Box(Modifier.size(56.dp).background(Color.Black.copy(alpha = 0.6f), CircleShape), contentAlignment = Alignment.Center) {
                Icon(Icons.Default.PlayArrow, contentDescription = label, tint = Color.White, modifier = Modifier.size(34.dp))
            }
        }
        caption?.let { Text(it, fontSize = 12.sp, color = TextMuted, modifier = Modifier.padding(top = 4.dp)) }
    }
}
