package com.example.intelfeed.data.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class BoardEntity(
    @SerialName("entity_type") val entityType: String,
    @SerialName("entity_key") val entityKey: String,
    val label: String
)

@Serializable
data class BoardHeadline(@SerialName("entry_id") val entryId: String? = null, val title: String? = null)

@Serializable
data class BoardThreat(
    @SerialName("entity_type") val entityType: String,
    @SerialName("entity_key") val entityKey: String,
    val label: String,
    val state: String = "open",
    val stories: Int = 0,
    val attention: Int = 0,
    val brief: String? = null,
    val headline: BoardHeadline? = null,
    @SerialName("thread_slug") val threadSlug: String? = null,
    @SerialName("thread_title") val threadTitle: String? = null,
    @SerialName("is_story") val isStory: Boolean = false,
    @SerialName("is_kev") val isKev: Boolean = false,
    @SerialName("in_stack") val inStack: Boolean = false,
    @SerialName("merged_from") val mergedFrom: List<BoardEntity> = emptyList()
)

@Serializable
data class ThreatStateUpdate(val state: String)

@Serializable
data class RuleVersion(
    val id: String,
    @SerialName("version_number") val number: Int,
    @SerialName("rule_content") val content: String,
    @SerialName("change_description") val description: String? = null,
    @SerialName("created_at") val createdAt: String
)

@Serializable
data class UpstreamCommit(
    @SerialName("short_sha") val shortSha: String = "",
    val message: String? = null,
    val author: String? = null,
    val date: String? = null,
    val url: String? = null
)

@Serializable
data class RuleCommitTimeline(
    val repo: String? = null,
    val commits: List<UpstreamCommit> = emptyList()
)

data class RuleHistory(val versions: List<RuleVersion>, val upstream: RuleCommitTimeline)

@Serializable
data class IntelReport(
    val id: String,
    val title: String,
    val summary: String? = null,
    @SerialName("template_type") val templateType: String,
    val status: String,
    @SerialName("tlp_marking") val tlp: String,
    val version: Int = 1
) {
    val allowsPublicLink: Boolean get() = tlp in setOf("TLP:CLEAR", "TLP:GREEN")
}

@Serializable
data class ContextColumn(val id: String, val label: String, @SerialName("source_label") val sourceLabel: String)

@Serializable
data class ReportTemplateList(val templates: List<ReportTemplate>)

@Serializable
data class ReportTemplate(val type: String, val name: String)

@Serializable
data class TelemetryNote(
    val id: String,
    @SerialName("source_name") val sourceName: String,
    @SerialName("page_title") val pageTitle: String? = null,
    val quote: String? = null,
    val content: String? = null,
    val url: String? = null,
    val username: String? = null,
    @SerialName("created_at") val createdAt: String? = null
)

@Serializable
data class HuntTelemetry(val source: String, val have: Boolean = false)

@Serializable
data class HuntHypothesis(
    val id: String,
    val title: String,
    val hypothesis: String = "",
    val query: String = "",
    val evidence: String? = null,
    @SerialName("log_source") val logSource: String? = null,
    @SerialName("source_name") val sourceName: String? = null,
    @SerialName("source_have") val sourceHave: Boolean? = null,
    @SerialName("query_notes") val queryNotes: String? = null,
    @SerialName("false_positives") val falsePositives: String? = null,
    val telemetry: List<HuntTelemetry> = emptyList(),
    val runnable: Boolean = true
)

@Serializable
data class HuntPack(val hypotheses: List<HuntHypothesis> = emptyList())

@Serializable
data class HuntPackResponse(
    val status: String,
    @SerialName("language_name") val languageName: String,
    val pack: HuntPack? = null,
    val error: String? = null
)

@Serializable
data class RelationshipEvidence(
    @SerialName("adjudication_verdict") val verdict: String? = null,
    @SerialName("article_count") val articleCount: Int = 0,
    val articles: List<RelationshipArticle> = emptyList(),
    val reviews: List<RelationshipReview> = emptyList()
)

@Serializable
data class RelationshipArticle(
    @SerialName("entry_id") val entryId: String,
    val title: String,
    @SerialName("feed_title") val feedTitle: String = "",
    @SerialName("analysis_sentence") val analysisSentence: String? = null,
    val passages: List<String> = emptyList(),
    @SerialName("source_only") val sourceOnly: String? = null,
    @SerialName("target_only") val targetOnly: String? = null
)

@Serializable
data class RelationshipReview(
    val reviewer: String,
    val verdict: String,
    val confidence: String? = null,
    val reason: String? = null,
    val quote: String? = null,
    val counted: Boolean = true,
    @SerialName("entry_id") val entryId: String? = null,
    @SerialName("entry_title") val entryTitle: String? = null
)

@Serializable
data class ReviewFeedPage(
    val rows: List<ReviewFeedRow> = emptyList(),
    @SerialName("has_more") val hasMore: Boolean = false,
    @SerialName("next_offset") val nextOffset: Int
)

@Serializable
data class ReviewFeedRow(
    val id: String,
    val source: String,
    val action: String,
    val subject: String? = null,
    val reason: String? = null,
    val origin: String? = null,
    val confidence: String? = null,
    @SerialName("entity_type") val entityType: String? = null,
    @SerialName("entity_id") val entityId: String? = null,
    @SerialName("entity_name") val entityName: String? = null,
    @SerialName("applied_by") val appliedBy: String? = null,
    @SerialName("applied_by_name") val appliedByName: String? = null,
    val links: List<ReviewLink> = emptyList()
)

@Serializable
data class ReviewLink(val kind: String, @SerialName("entity_id") val id: String? = null, val label: String = "")

@Serializable
data class ReviewEntity(
    val id: String,
    @SerialName("entity_type") val entityType: String,
    val name: String,
    val status: String,
    @SerialName("created_confidence") val confidence: String? = null,
    @SerialName("created_from_entry_id") val entryId: String? = null,
    @SerialName("source_entry_title") val entryTitle: String? = null,
    @SerialName("duplicate_of") val duplicateOf: String? = null
)
