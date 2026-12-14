package com.example.intelfeed.data.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class LoginRequest(
    val username: String,
    val password: String,
    @SerialName("invite_code") val inviteCode: String? = null
)

@Serializable
data class RefreshTokenRequest(
    @SerialName("refresh_token") val refreshToken: String
)

@Serializable
data class LogoutRequest(
    @SerialName("refresh_token") val refreshToken: String? = null
)

@Serializable
data class AuthTokens(
    @SerialName("access_token") val accessToken: String,
    @SerialName("refresh_token") val refreshToken: String? = null
)

@Serializable
data class UserProfile(
    val id: String? = null,
    val username: String? = null,
    val role: String? = null,
    @SerialName("theme_id") val themeId: String? = null,
    // The account's settings blob, shared with the web. The app reads priority_floor from it.
    val settings: kotlinx.serialization.json.JsonObject? = null
) {
    /** Where priority starts in this reader's list, 0–10 (Settings "Priority starts at"). Null follows the server's threshold. */
    val priorityFloor: Double?
        get() = (settings?.get("priority_floor") as? kotlinx.serialization.json.JsonPrimitive)
            ?.takeUnless { it is kotlinx.serialization.json.JsonNull }
            ?.content?.toDoubleOrNull()?.takeIf { it in 0.0..10.0 }
}

/** PATCH /api/auth/me/settings: merges just these top-level keys into the account's settings. */
@Serializable
data class UserSettingsPatch(val settings: kotlinx.serialization.json.JsonObject)

