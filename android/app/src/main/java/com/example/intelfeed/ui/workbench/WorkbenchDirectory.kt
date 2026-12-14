package com.example.intelfeed.ui.workbench

import com.example.intelfeed.data.model.BoardThreat
import com.example.intelfeed.data.model.IntelReport
import com.example.intelfeed.data.model.TelemetryNote
import com.example.intelfeed.ui.WorkbenchTab
import com.example.intelfeed.data.model.EntityType
import com.example.intelfeed.data.repository.IntelFeedRepository
import com.example.intelfeed.data.repository.OffsetPage
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import com.example.intelfeed.ui.entity.Badge
import com.example.intelfeed.ui.entity.EntityRef
import com.example.intelfeed.ui.entity.Tone
import com.example.intelfeed.ui.entity.toWorkbenchItem
import com.example.intelfeed.ui.entity.WorkbenchItem

sealed interface WorkbenchRow {
    val key: String

    data class Entity(val item: WorkbenchItem) : WorkbenchRow {
        override val key = "${item.ref.type.key}:${item.ref.id}"
    }
    data class Threat(val item: BoardThreat) : WorkbenchRow {
        override val key = "${item.entityType}:${item.entityKey}"
    }
    data class Report(val item: IntelReport) : WorkbenchRow {
        override val key = item.id
    }
    data class Review(
        override val key: String, val title: String, val action: String, val description: String? = null,
        val source: String? = null, val confidence: String? = null, val appliedBy: String? = null,
        val entity: EntityRef? = null, val entryId: String? = null, val entryTitle: String? = null,
        val relationshipId: String? = null, val duplicateOf: String? = null
    ) : WorkbenchRow

    data class Note(val item: TelemetryNote) : WorkbenchRow {
        override val key = item.id
    }

    /** Workbench › Notes: a note on an article or story, or on an entity. [context] says what it is attached to. */
    data class UserNote(
        override val key: String,
        val title: String?,
        val body: String,
        val author: String?,
        val updatedAt: String?,
        val context: String?,
        val pinned: Boolean = false,
        val entryId: String? = null,
        val entity: EntityRef? = null
    ) : WorkbenchRow
}

/** One Notes-page row with its sort time. */
private data class TimedRow(val at: String, val row: WorkbenchRow)

/**
 * The web's Notes page: article and story notes, entity notes and telemetry source notes in one list, most recently
 * updated first. [source] narrows it to one kind ("article", "entity", "telemetry") or to pinned notes. A source
 * that fails to load is left out rather than failing the page.
 */
internal suspend fun IntelFeedRepository.loadAllNotes(search: String?, source: String?): Result<List<WorkbenchRow>> = runCatching {
    coroutineScope {
        val wantArticle = source == null || source == "article" || source == "pinned"
        val wantEntity = source == null || source == "entity"
        val wantTelemetry = source == null || source == "telemetry"
        val articles = async { if (wantArticle) listNotes(search, pinned = source == "pinned").getOrDefault(emptyList()) else emptyList() }
        val entities = async { if (wantEntity) searchEntityNotes(search).getOrDefault(emptyList()) else emptyList() }
        val telemetry = async { if (wantTelemetry) listTelemetryNotes(search).getOrDefault(emptyList()) else emptyList() }
        val rows = articles.await().map { n ->
            TimedRow(n.updatedAt ?: n.createdAt ?: "", WorkbenchRow.UserNote(
                key = "n:${n.id}", title = n.title?.ifBlank { null }, body = n.displayText, author = n.creatorUsername,
                updatedAt = n.updatedAt ?: n.createdAt, pinned = n.isPinned, entryId = n.entryId,
                context = when {
                    n.entryTitle != null -> listOfNotNull(n.feedTitle, n.entryTitle).joinToString(" › ")
                    n.threadId != null -> "Story note"
                    else -> null
                }
            ))
        } + entities.await().map { n ->
            val type = EntityType.fromKey(n.entityType)
            val name = n.entityName ?: n.entityType?.replace('_', ' ')
            TimedRow(n.updatedAt ?: n.createdAt ?: "", WorkbenchRow.UserNote(
                key = "e:${n.id}", title = n.title?.ifBlank { null }, body = com.example.intelfeed.util.MarkdownText.toPlainText(n.content.orEmpty()), author = n.username,
                updatedAt = n.updatedAt ?: n.createdAt,
                context = listOfNotNull(type?.label, name).joinToString(" · ").ifEmpty { null },
                entity = if (type != null && n.entityId != null) EntityRef(type, n.entityId, name ?: "") else null
            ))
        } + telemetry.await().map { TimedRow(it.createdAt ?: "", WorkbenchRow.Note(it)) }
        rows.sortedByDescending { it.at }.map { it.row }
    }
}

/** The badge a watched entity carries in the Watchlist; directory rows show it as an eye instead of text. */
const val WATCHING_BADGE = "Watching"

data class WorkbenchQuery(val search: String = "", val filters: Map<String, String> = emptyMap()) {
    fun parameters(): Map<String, String> = buildMap {
        putAll(filters - "sort")
        filters["sort"]?.let {
            put("sort_by", it.substringBefore(':'))
            put("sort_order", it.substringAfter(':'))
        }
    }
}

data class FilterOption(val value: String, val label: String)
data class WorkbenchFilter(
    val key: String,
    val label: String,
    val options: List<FilterOption> = emptyList(),
    val defaultLabel: String = "Any"
)

private fun choices(key: String, label: String, vararg values: String, default: String = "Any") =
    WorkbenchFilter(key, label, values.map { value ->
        val wire = value.substringBefore('|')
        FilterOption(wire, value.substringAfter('|', wire.replace('_', ' ').replace('-', ' ').replaceFirstChar { it.uppercase() }))
    }, default)

private const val NAME = "name:asc|Name A–Z"
private const val ARTICLES = "article_count:desc|Most articles"
private const val RECENT = "last_seen_at:desc|Last seen"
private fun sort(vararg options: String) = choices("sort", "Sort by", *options, default = "Server default")

// These keys and choices mirror the list routes in backend/app/api. A field with no
// choices accepts the server's exact stored value, including instance-specific types.
fun WorkbenchTab.filterFields(): List<WorkbenchFilter> = when (this) {
    WorkbenchTab.THREATS -> listOf(
        choices("facet", "Show", "threats|Threats and stories", "vulns|Vulnerabilities", default = "All threats and vulnerabilities"),
        choices("window", "Time window", "7d|7 days", "30d|30 days", default = "14 days"),
        choices("min_attention", "Minimum sources", "1", "5", "10", default = "3")
    )
    WorkbenchTab.ACTORS -> listOf(sort(NAME, ARTICLES, RECENT))
    WorkbenchTab.MALWARE -> listOf(WorkbenchFilter("malware_type", "Malware type"), sort(NAME, ARTICLES, RECENT))
    WorkbenchTab.CVES -> listOf(
        choices("severity", "Severity", "CRITICAL|Critical", "HIGH|High", "MEDIUM|Medium", "LOW|Low"),
        choices("kev_only", "CISA catalog", "true|Known exploited only"),
        sort("risk_tier:desc|Highest risk", "cvss_score:desc|Highest CVSS", "epss_score:desc|Highest EPSS", "first_seen_at:desc|Newest", ARTICLES)
    )
    WorkbenchTab.TTPS -> listOf(
        choices("tactic", "ATT&CK tactic", "reconnaissance", "resource-development", "initial-access", "execution",
            "persistence", "privilege-escalation", "defense-evasion", "credential-access", "discovery",
            "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"),
        sort("technique_name:asc|Name A–Z", ARTICLES, RECENT)
    )
    WorkbenchTab.WEAKNESSES -> listOf(
        choices("kind", "Kind", "weakness", "category"),
        choices("abstraction", "Abstraction", "Pillar", "Class", "Base", "Variant", "Compound"),
        choices("observed_only", "Observed", "true|Observed only"),
        choices("mapping_usage", "MITRE mapping guidance", "Allowed", "Allowed-with-Review", "Discouraged", "Prohibited"),
        choices("include_deprecated", "Retired entries", "false|Exclude retired", default = "Include retired"),
        sort(NAME, "cve_count:desc|Most CVEs", "kev_count:desc|Most known exploited CVEs")
    )
    WorkbenchTab.OBSERVABLES -> listOf(
        choices("kind", "Kind", "ipv4|IPv4", "ipv6|IPv6", "domain", "url|URL", "uri_path|URI path", "md5|MD5",
            "sha1|SHA-1", "sha256|SHA-256", "email", "path", "registry", "cmdline|Command line", "mutex",
            "ja3|JA3", "ja4|JA4", "cert_fingerprint", "named_pipe", "scheduled_task", "http_header", "service_name", "user_agent", "script"),
        choices("status", "Status", "active", "aging", "expired"),
        choices("min_confidence", "Minimum confidence", "0.5|50%", "0.75|75%", "0.9|90%"),
        choices("infra_tag", "Infrastructure", "none|Indicators only", "any|Tagged infrastructure",
            "vpn|VPN", "proxy", "tor|Tor", "rmm|Remote management", "kvm|KVM", "scanner", "phish_sim|Phishing simulation"),
        choices("created_via", "Captured by", "ai_extraction|AI analysis", "ttp_observable|Technique", "ioc_list|Indicator feed",
            "publisher_ioc|Article indicator table", "adjudicator", "manual|Analyst"),
        sort(RECENT, "current_confidence:desc|Highest confidence", "report_count:desc|Most sources")
    )
    WorkbenchTab.COUNTRIES -> listOf(WorkbenchFilter("region", "Region"), sort(NAME, ARTICLES, RECENT))
    WorkbenchTab.PRODUCTS -> listOf(WorkbenchFilter("product_type", "Product type"), sort(NAME, ARTICLES, RECENT))
    WorkbenchTab.VENDORS -> listOf(WorkbenchFilter("vendor_type", "Vendor type"), sort(NAME, ARTICLES, RECENT))
    WorkbenchTab.TOOLS -> listOf(WorkbenchFilter("tool_type", "Tool type"), sort(NAME, ARTICLES, RECENT))
    WorkbenchTab.MITIGATIONS -> listOf(sort(NAME, ARTICLES, "mitre_id:asc|MITRE ID"))
    WorkbenchTab.RULES -> listOf(
        choices("rule_type", "Format", "sigma|Sigma", "yara|YARA", "snort_suricata|Snort / Suricata",
            "kql|KQL", "splunk_spl|Splunk SPL", "crowdstrike_ql|CrowdStrike QL", "elastic_ql|Elastic QL",
            "panther|Panther", "yaral|YARA-L", "aql|AQL", "sumo|Sumo Logic", "sql|SQL", "nuclei|Nuclei"),
        choices("severity", "Severity", "critical", "high", "medium", "low", "informational"),
        choices("is_draft", "Draft status", "true|Draft", "false|Published"),
        choices("authored_local", "Origin", "true|Locally authored", "false|Imported"),
        WorkbenchFilter("source_repo", "Source repository"),
        WorkbenchFilter("technique", "ATT&CK technique ID"),
        WorkbenchFilter("cve", "CVE ID"),
        WorkbenchFilter("product", "Product"),
        sort("title:asc|Title A–Z", "updated_at:desc|Recently updated", "upstream_updated_at:desc|Upstream updated")
    )
    WorkbenchTab.CAMPAIGNS -> listOf(choices("status", "Status", "active", "monitoring", "closed", "historical"))
    WorkbenchTab.WATCHLIST -> listOf(choices("mode", "Watch mode", "watch|Watching", "mute|Muted"))
    WorkbenchTab.REPORTS -> listOf(
        choices("status", "Status", "draft", "published", "archived"),
        WorkbenchFilter("template_type", "Report template"),
        sort("updated_at:desc|Recently updated", "created_at:desc|Newest", "title:asc|Title A–Z")
    )
    WorkbenchTab.TELEMETRY_NOTES -> listOf(WorkbenchFilter("source", "Source name"))
    WorkbenchTab.NOTES -> listOf(choices("source", "Note source", "article|Article notes", "entity|Entity notes", "telemetry|Telemetry source notes", "pinned|Pinned", default = "All notes"))
    WorkbenchTab.REVIEW_QUEUE -> listOf(
        choices("domain", "Domain", "links", "entities", "relationships"),
        choices("origin", "Proposed by", "adjudicator", "merge_review|Duplicate review", "scan")
    )
    WorkbenchTab.REVIEW_HISTORY -> listOf(choices("applied_by", "Applied by", "person|A person", "adjudicator", "merge_review|Duplicate review"))
    WorkbenchTab.REVIEW_ENTITIES -> listOf(
        choices("status", "Status", "dupe|Possible duplicates", "orphan|Orphans", "linked|Linked", default = "Needs review"),
        choices("types", "Entity type", "threat_actor", "malware", "tool", "cve|CVE", "ttp|Technique", "observable"),
        sort("name:asc|Name A–Z", "created:desc|Newest", "entries:desc|Most articles")
    )
    WorkbenchTab.REVIEW_RELATIONSHIPS -> listOf(
        choices("entity_type", "Entity type", "threat_actor", "malware", "cve|CVE", "ttp|Technique", "tool", "campaign"),
        WorkbenchFilter("relationship_type", "Relationship verb")
    )
    WorkbenchTab.ATTACK_MATRIX, WorkbenchTab.RANSOMWARE -> emptyList()
}

/**
 * The board states the threat switch shows for its [state] filter (null: Open). The board returns open and tracked
 * threats, and handled and dismissed (muted) ones only when asked; Handled lists both, so a dismissed threat can be
 * reopened.
 */
internal fun threatStatesShown(state: String?): Set<String> = when (state ?: "open") {
    "handled" -> setOf("handled", "muted")
    else -> setOf(state ?: "open")
}

/** The board rows the threat switch shows for its [state] filter. */
internal fun threatsInState(threats: List<BoardThreat>, state: String?): List<BoardThreat> {
    val shown = threatStatesShown(state)
    return threats.filter { it.state in shown }
}

internal suspend fun IntelFeedRepository.loadWorkbenchFilters(tab: WorkbenchTab): Result<List<WorkbenchFilter>> {
    val fields = tab.filterFields()
    fun choicesFor(key: String, options: List<FilterOption>) =
        fields.map { if (it.key == key) it.copy(options = options) else it }

    return when (tab) {
        WorkbenchTab.REPORTS -> getReportTemplates().map { templates ->
            choicesFor("template_type", templates.map { FilterOption(it.type, it.name) })
        }
        WorkbenchTab.TELEMETRY_NOTES -> getTelemetryNoteCounts().map { counts ->
            choicesFor("source", counts.keys.sortedBy { it.lowercase() }.map { FilterOption(it, it) })
        }
        WorkbenchTab.ACTORS, WorkbenchTab.MALWARE, WorkbenchTab.CVES, WorkbenchTab.TTPS,
        WorkbenchTab.OBSERVABLES, WorkbenchTab.TOOLS, WorkbenchTab.VENDORS -> getContextColumns(requireNotNull(tab.type).key).map { columns ->
            fields + columns.map { WorkbenchFilter(it.id, "${it.sourceLabel} · ${it.label}") }
        }
        else -> Result.success(fields)
    }
}

internal suspend fun IntelFeedRepository.fetchWorkbenchPage(
    tab: WorkbenchTab, query: WorkbenchQuery, offset: Int
): Result<OffsetPage<WorkbenchRow>> {
    val search = query.search.trim().ifEmpty { null }
    val params = query.parameters()
    fun <T> Result<OffsetPage<T>>.rows(transform: (T) -> WorkbenchRow): Result<OffsetPage<WorkbenchRow>> =
        map { OffsetPage(it.items.map(transform), it.total, it.hasMore, it.nextOffset) }

    return when (tab) {
        WorkbenchTab.THREATS -> {
            val state = params["state"]
            getThreatBoard(
                params["facet"] ?: "all", params["window"] ?: "14d", params["min_attention"]?.toIntOrNull() ?: 3,
                includeHandled = threatStatesShown(state).any { it == "handled" || it == "muted" }
            ).map { page ->
                val kept = threatsInState(page.items, state)
                OffsetPage(kept, kept.size, false, kept.size)
            }.rows(WorkbenchRow::Threat)
        }
        WorkbenchTab.REPORTS -> getIntelReports(offset, params).rows(WorkbenchRow::Report)
        WorkbenchTab.TELEMETRY_NOTES -> getTelemetryNotes(search, params["source"], offset).rows(WorkbenchRow::Note)
        // One page, like the web: up to 200 of each kind, merged.
        WorkbenchTab.NOTES -> if (offset > 0) Result.success(OffsetPage(emptyList(), null, false, offset))
            else loadAllNotes(search, params["source"]).map { OffsetPage(it, it.size, false, it.size) }
        WorkbenchTab.ACTORS -> getThreatActors(search, offset, filters = params).rows { WorkbenchRow.Entity(it.toWorkbenchItem()) }
        WorkbenchTab.MALWARE -> getMalware(search, offset, filters = params).rows { WorkbenchRow.Entity(it.toWorkbenchItem()) }
        WorkbenchTab.CVES -> getCves(search, offset, filters = params).rows { WorkbenchRow.Entity(it.toWorkbenchItem()) }
        WorkbenchTab.TTPS -> getTtps(search, offset, filters = params).rows { WorkbenchRow.Entity(it.toWorkbenchItem()) }
        WorkbenchTab.WEAKNESSES -> getCwes(search, offset, filters = params).rows { WorkbenchRow.Entity(it.toWorkbenchItem()) }
        WorkbenchTab.OBSERVABLES -> getObservables(search, offset, filters = params).rows { WorkbenchRow.Entity(it.toWorkbenchItem()) }
        WorkbenchTab.TOOLS -> getTools(search, offset, filters = params).rows { WorkbenchRow.Entity(it.toWorkbenchItem()) }
        WorkbenchTab.VENDORS -> getVendors(search, offset, filters = params).rows { WorkbenchRow.Entity(it.toWorkbenchItem()) }
        WorkbenchTab.PRODUCTS -> getProducts(search, offset, filters = params).rows { WorkbenchRow.Entity(it.toWorkbenchItem()) }
        WorkbenchTab.COUNTRIES -> getCountries(search, offset, filters = params).rows { WorkbenchRow.Entity(it.toWorkbenchItem()) }
        WorkbenchTab.RULES -> getDetectionRules(search, offset, filters = params).rows { WorkbenchRow.Entity(it.toWorkbenchItem()) }
        WorkbenchTab.CAMPAIGNS -> getCampaigns(search, offset, status = params["status"], stopEarly = true).rows { WorkbenchRow.Entity(it.toWorkbenchItem()) }
        WorkbenchTab.MITIGATIONS -> getMitigations(search, offset, filters = params).rows { WorkbenchRow.Entity(it.toWorkbenchItem()) }
        WorkbenchTab.REVIEW_QUEUE, WorkbenchTab.REVIEW_HISTORY ->
            getReviewFeed(tab == WorkbenchTab.REVIEW_HISTORY, search, offset, params).rows { row ->
                val name = row.entityName ?: row.subject ?: row.action.replace('_', ' ')
                val article = row.links.firstOrNull { it.kind == "entry" && it.id != null }
                WorkbenchRow.Review("${row.source}:${row.id}", name, row.action, row.reason,
                    source = row.origin ?: row.source, confidence = row.confidence, appliedBy = row.appliedByName ?: row.appliedBy,
                    entity = EntityType.fromKey(row.entityType)?.let { type -> row.entityId?.let { EntityRef(type, it, name) } },
                    entryId = article?.id, entryTitle = article?.label)
            }
        WorkbenchTab.REVIEW_ENTITIES -> getReviewEntities(search, offset, params).rows { row ->
            WorkbenchRow.Review("${row.entityType}:${row.id}", row.name, row.status,
                duplicateOf = row.duplicateOf, confidence = row.confidence,
                entity = EntityType.fromKey(row.entityType)?.let { EntityRef(it, row.id, row.name) },
                entryId = row.entryId, entryTitle = row.entryTitle)
        }
        WorkbenchTab.REVIEW_RELATIONSHIPS -> getUnreviewedRelationships(search, offset, params).rows { row ->
            WorkbenchRow.Review(row.id, "${row.sourceName ?: row.sourceId} → ${row.targetName ?: row.targetId}",
                row.relationshipType, row.description, row.source, row.confidence, relationshipId = row.id)
        }
        WorkbenchTab.WATCHLIST -> getWatchlist().map { entries ->
            val rows = entries.mapNotNull { entry ->
                val type = EntityType.fromKey(entry.entityType) ?: return@mapNotNull null
                val name = entry.entityName ?: entry.entityId
                if (search != null && !name.contains(search, ignoreCase = true)) return@mapNotNull null
                if (params["mode"] != null && entry.mode != params["mode"]) return@mapNotNull null
                val badge = if (entry.mode == "mute") Badge("Muted") else Badge(WATCHING_BADGE, Tone.SUCCESS)
                WorkbenchRow.Entity(WorkbenchItem(EntityRef(type, entry.entityId, name), name,
                    subtitle = type.label, badges = listOf(badge)))
            }
            OffsetPage(rows, rows.size, false, rows.size)
        }
        WorkbenchTab.ATTACK_MATRIX, WorkbenchTab.RANSOMWARE -> Result.success(OffsetPage(emptyList(), 0, false, 0))
    }
}
