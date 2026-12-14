package com.example.intelfeed.ui.thread

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.intelfeed.data.model.ThreadDetail
import com.example.intelfeed.data.repository.BulkAction
import com.example.intelfeed.data.repository.IntelFeedRepository
import com.example.intelfeed.ui.ErrorText
import com.example.intelfeed.ui.UiMessenger
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** The coverage list's order, as the web story page offers it. */
enum class CoverageSort(val label: String) { NEWEST("Newest"), STRONGEST("Strongest"), BY_OUTLET("By outlet") }

data class ThreadUiState(
    val detail: ThreadDetail? = null,
    val loading: Boolean = true,
    val error: String? = null,
    val coverageSort: CoverageSort = CoverageSort.NEWEST
)

/** A story thread: the spine of what changed, and every outlet's article folded under it. */
class ThreadViewModel(
    private val slug: String,
    private val repository: IntelFeedRepository,
    private val messenger: UiMessenger
) : ViewModel() {

    private val _state = MutableStateFlow(ThreadUiState())
    val state: StateFlow<ThreadUiState> = _state.asStateFlow()

    init {
        viewModelScope.launch {
            repository.entryUpdates.collect { u ->
                val read = u.isRead ?: return@collect
                _state.update { s ->
                    s.copy(detail = s.detail?.let { d ->
                        d.copy(members = d.members.map { m -> if (m.entryId == u.id) m.copy(isRead = read) else m })
                    })
                }
            }
        }
        load()
    }

    fun load() {
        _state.update { it.copy(loading = true, error = null) }
        viewModelScope.launch {
            repository.getThread(slug).fold(
                onSuccess = { detail ->
                    _state.update { it.copy(detail = detail, loading = false) }
                    // Same as the web reader: stamps the thread as seen, which resets "new since opened".
                    detail.id?.let { repository.markThreadOpened(it) }
                },
                onFailure = { e -> _state.update { it.copy(loading = false, error = ErrorText.describe(e)) } }
            )
        }
    }

    fun setCoverageSort(sort: CoverageSort) = _state.update { it.copy(coverageSort = sort) }

    /** Stars or unstars the story itself (its articles keep their own stars). Shown at once, put back if the server refuses. */
    fun toggleStar() {
        val detail = _state.value.detail ?: return
        val id = detail.id ?: return
        val current = detail.isStarred ?: return
        _state.update { it.copy(detail = it.detail?.copy(isStarred = !current)) }
        viewModelScope.launch {
            repository.setThreadStarred(id, current, !current).fold(
                onSuccess = { on -> _state.update { it.copy(detail = it.detail?.copy(isStarred = on)) } },
                onFailure = { e ->
                    _state.update { it.copy(detail = it.detail?.copy(isStarred = current)) }
                    messenger.showError("star the story", e)
                }
            )
        }
    }

    fun toggleBookmark() {
        val detail = _state.value.detail ?: return
        val id = detail.id ?: return
        val current = detail.isBookmarked ?: return
        _state.update { it.copy(detail = it.detail?.copy(isBookmarked = !current)) }
        viewModelScope.launch {
            repository.setThreadBookmarked(id, current, !current).fold(
                onSuccess = { on -> _state.update { it.copy(detail = it.detail?.copy(isBookmarked = on)) } },
                onFailure = { e ->
                    _state.update { it.copy(detail = it.detail?.copy(isBookmarked = current)) }
                    messenger.showError("bookmark the story", e)
                }
            )
        }
    }

    /** A public link to the story, handed to [onReady] for the share sheet. */
    fun createShareLink(onReady: (String) -> Unit) {
        val id = _state.value.detail?.id ?: return
        viewModelScope.launch {
            repository.createThreadShareLink(id).fold(onSuccess = onReady, onFailure = { messenger.showError("create a share link", it) })
        }
    }

    /** Marks every unread article in the story read. */
    fun markAllRead() {
        val members = _state.value.detail?.members ?: return
        val unread = members.filter { !it.isRead }
        if (unread.isEmpty()) return
        viewModelScope.launch {
            repository.bulkSet(BulkAction.READ, unread.associate { it.entryId to false }).fold(
                onSuccess = { messenger.show("Marked the story read") },
                onFailure = { messenger.showError("mark the story read", it) }
            )
        }
    }
}

/** One row of the coverage list: an outlet's heading (By outlet only) or an article, nested when it re-reports the one above it. */
sealed interface CoverageRow {
    val key: String

    data class Outlet(val name: String, val count: Int) : CoverageRow {
        override val key get() = "o:$name"
    }

    data class Article(val member: com.example.intelfeed.data.model.ThreadMember, val nested: Boolean) : CoverageRow {
        override val key get() = "m:${member.entryId}"
    }
}

/**
 * The story's articles in [sort] order, as the web's coverage list lays them out: a re-report sits under the article it
 * repeats (when that article is in the story) instead of among the originals. Newest by date, Strongest by priority
 * score (unscored last), By outlet grouped under each outlet, the outlet with most articles first.
 */
fun coverageRows(members: List<com.example.intelfeed.data.model.ThreadMember>, sort: CoverageSort): List<CoverageRow> {
    val ids = members.map { it.entryId }.toSet()
    val (echoes, tops) = members.partition { it.duplicateOfEntryId != null && it.duplicateOfEntryId in ids && it.duplicateOfEntryId != it.entryId }
    val echoesOf = echoes.groupBy { it.duplicateOfEntryId!! }
    val newest = compareByDescending<com.example.intelfeed.data.model.ThreadMember> { it.publishedAt ?: "" }
    fun withEchoes(member: com.example.intelfeed.data.model.ThreadMember): List<CoverageRow> =
        listOf(CoverageRow.Article(member, nested = false)) +
            echoesOf[member.entryId].orEmpty().sortedWith(newest).map { CoverageRow.Article(it, nested = true) }
    return when (sort) {
        CoverageSort.NEWEST -> tops.sortedWith(newest).flatMap(::withEchoes)
        CoverageSort.STRONGEST -> tops.sortedWith(
            compareBy<com.example.intelfeed.data.model.ThreadMember> { it.priorityScore == null }
                .thenByDescending { it.priorityScore ?: 0.0 }
                .then(newest)
        ).flatMap(::withEchoes)
        CoverageSort.BY_OUTLET -> tops.groupBy { it.source ?: it.feedTitle ?: "Unknown outlet" }
            .entries
            .sortedWith(compareByDescending<Map.Entry<String, List<com.example.intelfeed.data.model.ThreadMember>>> { it.value.size }.thenBy { it.key.lowercase() })
            .flatMap { (outlet, list) -> listOf(CoverageRow.Outlet(outlet, list.size)) + list.sortedWith(newest).flatMap(::withEchoes) }
    }
}

/** What's new to this reader: unread articles that are not re-reports, strongest first (the web's "New for you"). */
fun newForYou(members: List<com.example.intelfeed.data.model.ThreadMember>, limit: Int = 5): List<com.example.intelfeed.data.model.ThreadMember> =
    members.filter { !it.isRead && it.role != "echo" }
        .sortedWith(compareByDescending<com.example.intelfeed.data.model.ThreadMember> { it.priorityScore ?: -1.0 }.thenByDescending { it.publishedAt ?: "" })
        .take(limit)
