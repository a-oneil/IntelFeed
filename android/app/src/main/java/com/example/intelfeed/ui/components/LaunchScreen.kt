package com.example.intelfeed.ui.components

import androidx.compose.animation.Animatable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.Color
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import com.example.intelfeed.R
import com.example.intelfeed.theme.CyberBlue
import com.example.intelfeed.theme.SlateDark900

/** The mark's color in ic_launcher_foreground, which the system splash draws. */
private val LAUNCHER_MARK = Color(0xFFF78166)

/**
 * What shows while the stored session is read: the IntelFeed mark in the user's accent on their theme's
 * background, breathing slowly. It takes over from the system splash at the same size and position
 * (the splash draws the 108dp launcher foreground at 288dp) and in the splash's color, then eases into the
 * user's accent, so the handover doesn't jump.
 */
@Composable
fun LaunchScreen(modifier: Modifier = Modifier) {
    val pulse by rememberInfiniteTransition(label = "launch").animateFloat(
        initialValue = 1f,
        targetValue = 0.55f,
        animationSpec = infiniteRepeatable(tween(durationMillis = 900, easing = FastOutSlowInEasing), RepeatMode.Reverse),
        label = "launch-pulse"
    )
    val tint = remember { Animatable(LAUNCHER_MARK) }
    val accent = CyberBlue
    LaunchedEffect(accent) { tint.animateTo(accent, tween(durationMillis = 400)) }
    Box(modifier.fillMaxSize().background(SlateDark900), contentAlignment = Alignment.Center) {
        Icon(
            painter = painterResource(R.drawable.ic_launcher_foreground),
            contentDescription = "IntelFeed",
            tint = tint.value,
            modifier = Modifier.size(288.dp).graphicsLayer { alpha = pulse }
        )
    }
}
