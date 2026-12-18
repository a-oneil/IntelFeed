# Story Threads

For operators and contributors. It explains how story threads are built, how each thread's timeline is written, where threads appear, and which settings tune them. For the user view, read the user guide page [Story threads](guide/story-threads.md).

One news story often arrives twenty times from different outlets. A **story thread** groups those articles into one object: a timeline of what changed in each wave of coverage, the outlet that reported it first, and the re-reports grouped under the article they repeat. The same vectors that build threads also answer "find articles like this one".

Two other mechanisms handle repeats: the `feed_echo` signal lowers their score (`_feed_echo` in `backend/app/intelligence/signals.py:761`), and `temporal_clusters()` groups them on the fly by shared entities (`backend/app/intelligence/correlation.py:3222`). Neither produces an object that can be named, read or opened later.

- [Vector substrate](#vector-substrate)
- [How a thread is built](#how-a-thread-is-built)
- [The spine](#the-spine)
- [Where threads appear](#where-threads-appear)
- [Settings](#settings)
- [Operations](#operations)

---

## Vector substrate

An **embedding** is a list of numbers that places a text in "meaning space"; two articles about the same thing get vectors that point the same way (high cosine similarity).

- **Storage.** `entry_embeddings` holds one `halfvec(768)` per entry, with an HNSW cosine index (migration `s4t6u8w0x2y4`). `halfvec` uses 2 bytes per number instead of 4, which halves the index's memory at almost no loss of accuracy.
- **Database image.** pgvector is compiled into the database image from `db/Dockerfile`, on the same `postgres:16-alpine` base. The image must stay on Alpine (musl): moving an existing data directory to a glibc image changes text sorting and breaks every index on a text column until a full `REINDEX`.
- **The model.** `backend/app/services/embeddings.py` calls the embedding provider: an Ollama provider (`/api/embed`) or an OpenAI-compatible one (`/embeddings`, so OpenAI, OpenRouter, LM Studio, vLLM, llama.cpp or LiteLLM). `embedding_provider_id` names it; blank falls back to the first Ollama provider. The embedder does not use AI task assignments: it is bulk, non-generative work that must keep running even when every chat provider is paused. It has its own settings and borrows only the provider row's URL, key and (for OpenAI-compatible) its config.

**What gets embedded.** The title, a blank line, then the first 1,500 characters of the best body: the summary if it is a real lede (300 characters or more), otherwise the article text. Many feeds ship a summary of a few dozen characters, so preferring the summary every time would embed little more than the headline. No task prefix is added. nomic-embed-text documents `search_document:` and `clustering:` prefixes, but measured on real headline pairs the clustering prefix raised unrelated pairs much more than matched ones, which halves the gap the thresholds rely on.

**The sweeper** (`app.workers.embedding_tasks.embed_pending_entries`, job `embed-entries`, every 15 minutes, newest first) works three queues in order:

1. Entries with no vector.
2. Entries embedded with a different model.
3. Only when both are empty: the least-recently-checked stored vectors, re-hashed against the entry's current text. A re-fetched body, a re-sanitized article or a change to the embedded text above is picked up without a manual backfill. `verified_at` records how far the rotation has reached.

It does nothing while `embeddings_enabled` is off. It runs on the **default** queue: the `ai` worker runs one task at a time to pace a single GPU, and a backfill of thousands of entries there would block everything else.

## How a thread is built

`assign_entries()` (`backend/app/intelligence/story_threads.py:1206`) runs every two hours (job `story-threads`). For each article it checks whether the article continues an existing story. A quick pass (`thread_new_entries` in `backend/app/workers/thread_tasks.py`) runs the same logic after every `embed-entries` run that embedded something, over never-checked articles only, so a new article joins its running story within minutes; the full sweep also re-checks the last `thread_gap_days` of unthreaded articles and takes several minutes. A Redis lock keeps the two passes from running at once.

| Step | Rule |
|---|---|
| **Candidates** | Embedded, not yet threaded, inside `thread_window_days`, with at least `thread_min_body_chars` of body. Articles never checked before go first; within each group, **oldest first**, because a story's first article must exist before later waves can join it, and it identifies which outlet published first. Advisory bulletins are left out by the body floor and by title (`BULLETIN_TITLE_RE`); their vectors encode the template, not a subject, so they look similar to everything. Digests that say so in the headline (`DIGEST_TITLE_RE`: weekly roundups, newsletters, "week in review") are left out too. |
| **Retrieve** | The nearest open threads by centroid, limited to threads whose latest article is within `thread_gap_days` of this one and whose first article is within `thread_max_span_days` of it. An article three weeks after the last one, or past the story's longest run, starts a new story. |
| **Join** | All must hold: cosine to the centroid clears the bar minus `CENTROID_MARGIN` (0.08), checked first because it needs no query; cosine to the thread's **closest single article** clears the bar; the pair is not two unrelated catalogs (guard 5); the article is not a digest (guard 7) or about a different vulnerability (guard 8); the outlet is under its limit in the thread (guard 3). The bar is `thread_join_similarity` when the article shares an entity with the thread and `thread_join_similarity_no_entity` when it does not. In a thread with `ENTITY_REQUIRED_ABOVE` (12) or more articles, only a shared actor, malware family or CVE earns the lower bar; any other article has to clear the higher one. |
| **Echo** | A joining article at or above `thread_duplicate_similarity` to its closest article, published within `ECHO_MAX_DAYS` (3) of it, that names no actor, malware family or CVE that article and the thread lack, is a re-report (`_is_echo`). It is kept, linked to the article it repeats, and grouped under it. Products, tools and techniques are not counted as new: the extractor finds a different handful of them in two copies of one report. |
| **Promote** | Each pass, an echo that now scores higher than the article it repeats swaps places with it (`promote_stronger_echoes`): the stronger report is listed and the weaker one folds under it. Scores are set after an article joins, so this cannot be decided at join time. The opening article is never folded. |
| **Seed** | If no thread fits, look at unthreaded neighbors within `thread_gap_days` either side. A new thread starts when at least `thread_min_entries` articles clear `thread_seed_similarity`, from at least `thread_min_sources` distinct outlets, with no outlet over `DOMINANT_SOURCE_SHARE` (two thirds) or past `SAME_SOURCE_LIMIT`, and they are not a set of catalogs. |
| **Merge** | Open threads whose centroids reach `thread_merge_similarity`, whose time ranges overlap or come within `thread_gap_days` of each other, and whose combined run fits in `thread_max_span_days`, become one. A thread under `ENTITY_REQUIRED_ABOVE` articles that shares `MERGE_SHARED_ENTITIES` (2) key actors, malware families or CVEs with a bigger one needs only `thread_merge_similarity_shared_entity`. The pair then has to pass `_merge_refused`, the checks an article faces: it is refused when the two are entity-dense and barely overlap (guard 5), when they name different CVEs and share no actor or malware (guard 8), or when the survivor has `ENTITY_REQUIRED_ABOVE` or more articles and both name actors, malware or CVEs but none in common. A thread that names none of those can still be folded in. The per-outlet limit is not applied to merges. A refused pair is skipped for the rest of the pass, so the next-closest pair is tried. A thread seeded during a pass gets its centroid at once, so later candidates in the same pass can join it and the merge step can see it. The folded thread's slug and its star, bookmark, tags, notes and share links go to the survivor. |
| **Prune** | Threads whose stored counts differ from their rows in `story_thread_entries` are corrected, and a thread left with fewer than two articles is deleted. Feed retention and feed deletion remove rows from `story_thread_entries`; without this step the thread would keep stale counts and a timeline about articles that are gone. |

A thread that has had no new article for `thread_dormancy_days` becomes `dormant`: it stops accepting articles but keeps its history.

Eight guards:

1. **Closest article, not centroid.** A centroid is an average. The average of a twenty-article thread drifts toward "vulnerability news" and then attracts every vulnerability article, so joining on the centroid alone chains unrelated articles into one long thread.
2. **Background entities are not identity.** "Linux" and "Windows" each sit on a large share of any window. An entity linked to more than `AMBIENT_ENTITY_SHARE` (2%) of the window's articles is ignored in the shared-entity test. Both sides of that share count only articles a pass can thread (long enough, not a bulletin), so bulletin rows do not raise the ceiling. This is measured per window, and skipped when the window has fewer than `AMBIENT_MIN_WINDOW` (200) such articles, where the numbers are noise.
3. **One outlet is not corroboration.** An outlet may hold `SAME_SOURCE_LIMIT` (3) articles in a thread, or `SAME_SOURCE_SHARE` (15%) of the thread's articles when that is more (`source_limit()`). Past that it adds no more articles, in any role. Two unrelated Red Hat errata look like "0.9 cosine and no new entity" to an embedding, so echoes get no exemption. The share exists because a two-week story with 47 articles legitimately has five from its most active outlet; a thread made of one outlet's bulletins never grows large enough for the share to exceed three.
4. **Body floor, and a title test.** A large share of a typical window is template bulletin rows. The ones long enough to clear the floor (AusCERT's "package: CVSS (Max): 7.5" bulletins, Red Hat RHSA errata, NVD "CVE-YYYY-NNNNN: …" rows, ZDI and Siemens SSA advisories) are caught by `BULLETIN_TITLE_RE`. NVD needs this rule most: it mirrors every vendor's own advisory page, so a vendor's monthly release would otherwise arrive as "two outlets" agreeing on thirty bugs and seed a thread per CWE family.
5. **A catalog is not a story.** "CISA adds ownCloud, Linux Kernel and JFrog flaws to KEV" names many entities, and each installment names different ones. One chance overlap clears a shared-entity bar, so such roundups would chain into a fake story. When both sides name at least `ROUNDUP_MIN_ENTITIES` (4) entities and share less than `ROUNDUP_MIN_OVERLAP` (25%) of them, it is a catalog. An article that names no entities is never caught by this test.
6. **Never-checked articles go first.** Articles inside the gap window are offered again on every pass, in case their story has not broken yet. Once there are more of them than `thread_sweep_limit`, a plain oldest-first order would spend the whole pass re-checking old articles and never reach today's.
7. **A digest is not part of the story its lead item is about.** An embedding covers the title and the opening of the body, which for a digest is its first item only, so a digest lands in whichever story that item belongs to. An article naming `DIGEST_MIN_ENTITIES` (15) or more entities must share at least `DIGEST_MIN_OVERLAP` (15%) of its own entities with the thread. Guard 5 cannot catch this: it divides by the smaller side, and a thread keeps only 12 key entities.
8. **Another CVE is another story.** Two vulnerability stories about one product read alike (separate browser releases weeks apart sit at 0.99 cosine) and share the product. When the article and the thread both name CVEs, have none in common, and share no actor or malware family, the article does not join (`_different_vulnerability`). The same test keeps two such threads from merging and keeps such a neighbor out of a new thread's seed set.

An outlet is the article's host name, not its feed row, using `_source_key()` from `backend/app/intelligence/signals.py`; one outlet publishing through four feeds is one outlet. Every article the sweep considers is stamped `threaded_checked_at`, and stays eligible for re-checking only while it is inside its own gap window.

## The spine

`backend/app/services/thread_narrative.py` writes one update per wave of coverage, in one of two ways:

- **Heuristic** (no AI, the fallback). Updates are grouped by day. The day's highest-scoring article is the headline. The first day is marked `first_disclosure` and the day with the most coverage `peak`. Echoes are counted, not listed. Every thread has a readable timeline, even when no AI provider answers.
- **Written** (`story_thread_spine` prompt, `narrate-story-threads` job at 06:10 on the `ai` queue). A title, a one-line summary and an update per wave, under the same rules as the threat-board brief: only the supplied articles, no invented counts, hedges kept. Updates point at articles by their index in the prompt, which is mapped back to entry IDs.

A written timeline has up to ten updates. A thread with more than 24 articles is cut down to 24 for the prompt: the first report, the strongest article of the most recent day, the strongest of each day, then the strongest of the rest (`prompt_members`). Each update is dated by its earliest cited article, links to its strongest one, and the updates are stored in date order. Every article the model did not cite is then assigned to the update whose period it was published in, from that update's date to the next one's (`_assign_uncited`), so each update's `entry_ids` holds all of its articles and `collapsed_count` its echoes. The reader lists them under the update.

Both are keyed by a hash of the thread's articles, echoes left out (`member_hash`), so an unchanged thread costs nothing and an echo joining does not cause a rewrite. The hash includes `SPINE_VERSION`; raising it makes every stored timeline out of date, and the nightly job rewrites them over the following nights. The sweeper fills a heuristic timeline only where there is none, and never replaces a written timeline with a heuristic one.

`narrated_at` is set only when a model wrote the thread's current timeline: not by the heuristic fill, and not by an AI call that failed or timed out. The nightly job (`_narrate_story_threads`, `backend/app/workers/thread_tasks.py`) picks threads with no written timeline, or whose stored hash differs from the hash of their current articles. Open threads come first, ordered by the strongest article the timeline has not seen, then by latest article; threads that went dormant in the last 30 days follow. `thread_narrate_limit` caps the model calls per run, and the run stops starting new timelines after 25 minutes. A failed call on a thread that already has a written timeline keeps that timeline and its `narrated_at`; the hash stays out of date, so the next night tries again. A failed call on a thread with none writes the heuristic timeline.

Feed summaries vary in format (raw `<p>` markup, a Google News link wrapped around a long tracking token), so `clean_body()` strips tags and drops anything that is not prose.

## Where threads appear

**Ranked queue.** `GET /api/entries/priority-queue` (`build_priority_queue`, `backend/app/api/entries.py:1596`) returns entries and threads as one list, grouped by day (newest first, in the reader's time zone) and ranked by score within each day; `ThreadRow` draws the thread rows, under day dividers. A thread files under the day of its newest article. A thread ranks by the score of its best *non-echo* article, read or not, so reading one doesn't change it, and its articles are left out of the list as single rows: the thread row stands for them. The reader's main list (`GET /api/entries/reading-list`, `build_reading_list`, `backend/app/api/entries.py:2035`) ranks a thread among a day's rows under its Priority sort when the thread's best article clears the radar threshold (a thread under it is listed with that day's lower-priority rows, by date), and places threads among the articles under every other sort: by newest article, by the thread's own title, or by the read time of all its articles. Threads follow the list's read filter: with Hide Read on, a thread appears while it has something unread; with Hide Read off (or when the list falls back to read entries because nothing is unread), every open thread appears, read or not.

Leaving members out is safe because a thread always scores at least as high as each article it folds, so its row comes before them. With infinite scroll, a thread that outranks nothing on the current page waits for a later page instead of being added at the end. Otherwise the next page would insert it mid-list and shift every row under the reader's cursor. Threads still waiting when the last page loads go at the end. The reader, the CLI and agents all get the same order from this one endpoint.

**Reader pane.** `ThreadReader` shows, in order: what the thread produced (techniques, CVEs, products, rules); the unread articles, strongest first with scores ("New for you"); the timeline, with a bar per week of coverage marked where the timeline has an entry, and each entry's lead article and score; the coverage list, newest first by week (or by strength or outlet), with each echo under the article it repeats; and the nearest other threads, which open in the same pane. The sections are in `frontend/src/components/ThreadReaderSections.tsx` and their grouping and sorting in `frontend/src/utils/storyReader.ts`. An article opened from the pane records the story in `uiStore.storyReturn`; while that article is open, the article reader's bar leads back to the story and its arrows step through the story's unread articles.

**Thread row.** A row's count of new articles is `unread_beats`. `top_unread` on each thread (`GET /api/threads` and the queue rows) is the strongest unread non-echo article in a feed the reader can see: its id, title, outlet and score. The row names it beside the count. Each member in `GET /api/threads/{slug}` carries `added_at`, when it joined the thread.

**Threats board** (`/workbench/threats`, `backend/app/services/threat_board.py`). The ranking counts *stories*, not outlets. A row's `stories` is one per thread holding its coverage in the window, plus one per source domain no thread claimed. Without embeddings this is the number of distinct outlets; with them, a wave of re-reports counts once. `echoes_folded` shows the hidden count in the caption. Also:

- **The row's lead article** is its earliest article inside its main story, when one thread holds at least `THREAD_LEAD_SHARE` (half) of the row's articles. Within the story, an article that names the row's threat is preferred over one that does not.
- **Two rows merge into one** when a single thread holds `THREAD_MERGE_SHARE` (three quarters) of each and at least two of its articles, such as an operator and the payload it drops. Only open rows merge, and the absorbed rows are listed in `merged_from`. Two spellings of one threat also merge by name.
- **Stories with no entity get a row.** A thread whose articles name no actor, malware or CVE cannot key an entity row, so `build_story_rows` gives it one: keyed by the thread's slug, with `is_story` set and `collect` as its action. Opening it opens the thread (in the Workbench's docked reader from the board; `/priority-queue?thread=<slug>` is its shareable address). It must carry at least one technique, observable, or tracked product; otherwise any news story would qualify. Its unit count is its number of updates, and its technique count is capped at `STORY_TECHNIQUE_CAP` (6).
- **`GET /api/threat-board/precedent?thread=<slug>`** finds earlier threads similar to this one, from thread centroids, above the same 0.7 floor that "more like this" uses. The drawer shows the top match.
- The nightly `threat_brief` reduces its input to one article per story before prompting (`collect_brief_entries`, `backend/app/services/threat_brief.py:226`).

**Search.** The header search finds stories by title, summary and key entity names, in every status, and lists them in their own **Stories** section next to the articles (`_search_stories` in `backend/app/intelligence/correlation.py`). Stories belong to the `feeds` and `everything` scopes, not `workbench`, and `GET /api/intelligence/search` (the entity pickers, copilot mentions and browser extension) returns them only when asked with `entity_types=story`. The search page opens one in its own reader, beside the results. Threads are not in the Meilisearch index, so this is a PostgreSQL match, and article filters such as `tag:` do not apply to stories. See [query-language.md](query-language.md#stories-as-results).

**"More like this".** `GET /api/entries/{id}/similar` answers from the embedding index, and falls back to Meilisearch term overlap for entries that have no vector yet.

**Briefings.** The daily briefing (read by the Morning Briefing rule and the day-divider summaries) and batch `run_ai_task` actions reduce their input to one article per story (`fold_by_thread()`) and tell the model how many outlets carried each. Eight outlets reporting one zero-day count as one development. See [automation-ai-enrichment.md](automation-ai-enrichment.md#one-article-per-story).

**Scores.** With `thread_signals_enabled` on, the `feed_echo` and `source_convergence` signals read thread membership instead of counting shared entities in a 72-hour window. An article the thread grouped as an echo is the re-report, whatever its entity overlap; an article kept as an update is not, however many entities it shares; and the thread's outlet count is the corroboration. Articles are scored before they are threaded, so after each sweep `rescore_entries_for_threads` (`backend/app/workers/signal_tasks.py:412`) re-scores every article in each thread that changed: one more outlet on a story is one more point of corroboration for every article already in it. See [engine.md](engine.md#signal-catalog).

**Address.** A thread is addressed by its slug, made from the opening article's headline when the thread starts. When the nightly job writes a title, `retitle_slug()` (`backend/app/intelligence/story_threads.py`) makes the slug follow it, and the previous slug goes to `story_thread_slugs`. `GET /api/threads/{slug}` resolves a current slug, a previous one, or the visitor alias, so links made before a retitle keep working. A thread folded into another leaves its slug and its previous slugs to the survivor. The Threats board's decision on a story is keyed by slug and moves with the rename.

A thread has **no page of its own**. The queue is the index of current stories, and a second list of the same objects would duplicate it. `/priority-queue?thread=<slug>` opens one directly for bookmarks and links.

API: `GET /api/threads`, `GET /api/threads/{slug}`, `POST /api/threads/{id}/open` (records when you last saw the thread; `new_since_opened` counts members added after it), and the per-analyst routes below.

## A story acts like one article

A thread is treated as a single article made of many. Everything an analyst can do to an article, they can do to the story itself, and none of it touches the member articles.

| Feature | How it works | API |
|---|---|---|
| **Star, bookmark** | Per-analyst flags in `user_thread_states`, the same row that holds the "last opened" stamp. Starring a story stars none of its articles. | `PUT /api/threads/{id}/star`, `PUT /api/threads/{id}/bookmark` (each toggles and returns the new value) |
| **Read / unread** | No column of its own. A story is read when `unread_count` is 0. Marking it read or unread marks every member. A new member joining makes it unread again. | The entry bulk read routes |
| **Tags** | Rows in `thread_tags`, under the same scope rule as `entry_tags`: a global tag is one shared row (`user_id` NULL) that everyone sees, a personal tag is one row per analyst that only they see. Tag Manager's scope flip, merge and delete handle these rows along with the entry rows (`backend/app/services/entry_tags.py`, `backend/app/services/thread_tags.py`). Threads are not in the search index, so `tag:` search does not find them. | `GET`/`POST /api/tags/threads/{id}`, `DELETE /api/tags/threads/{id}/{tag_id}` |
| **Notes** | `notes.thread_id`. The story's notes panel lists the story's own notes, then the notes on its member articles, each labelled with its article. Notes are readable by everyone and editable by their author or an admin, as on articles. | `POST /api/notes/thread/{id}`, `GET /api/notes/thread/{id}` (returns `{story, articles}`), `GET /api/notes?thread_id=` |
| **Entities** | Every entity linked to any member article, of every entity type, with `count` = how many members mention it, most-mentioned first. The thread row's `key_entities` is the top 12 of the identity types only. | `GET /api/threads/{id}/entities` |
| **Share** | A public link in `shared_threads`, one per story per sharer, the same shape as an article's `shared_entries` link. **Share** in the story's **⋯** menu makes it (or returns the one you already have) and copies it. The link opens `/shared/story/<token>`: the story's summary, timeline and coverage, with no sign-in. Each member article opens inside the share at `/shared/story/<token>/a/<entry id>`, in the same view as a shared article, with read-aloud and the sharer's notes on it from before the link was made. The token opens the story's own members and nothing else; any other article is a 404. The story link runs no AI tasks and has no Ask Agent. A revoked or expired link stops working like an article's (`backend/app/api/shared_threads.py`). | `POST`/`GET`/`DELETE /api/threads/{id}/share`; public `GET /api/shared/story/{token}`, `GET /api/shared/story/{token}/entries/{entry_id}`, `GET /api/shared/story/{token}/og` |

Every thread row from `GET /api/threads` and `GET /api/threads/{slug}` carries `is_starred`, `is_bookmarked` and `tags` as the caller sees them; the ranked queue's thread rows carry the same fields. `GET /api/threads` takes `starred`, `bookmarked` and `tag_id` to list only the caller's starred, bookmarked or tagged stories; with any of them set the status filter defaults to `any`, so a dormant story you starred still shows.

Visitors in public read-only mode have none of this: the flags read false, tags are empty, the per-user filters return nothing, and `GET /api/threads/{id}/entities` counts only the members and entities a visitor may see.

**When threads merge or are pruned.** When `merge_overlapping()` folds one thread into another, `_carry_reader_state()` (`backend/app/intelligence/story_threads.py`) first moves the folded thread's analyst state onto the survivor: stars and bookmarks are combined (set on either side means set), the earlier "last opened" stamp is kept (never opened counts as earliest), tags move unless the survivor already has the same assignment, notes move, and share links move, so a link already sent opens the survivor. When a thread is pruned, its states, tags and share links are deleted with it (a pruned story's link is a 404), and its notes stay, with no thread.

## Settings

The embedding settings are under **Settings → AI Configuration → Embeddings**, beside the providers they call, and (all but the provider) inline on the `embed-entries` job row in Engine → Jobs. Full descriptions: [engine-settings.md](engine-settings.md#settings--ai-configuration--embeddings).

| Setting | Default | What it does |
|---|---|---|
| `embeddings_enabled` | `true` | Master switch for the embedding sweeper |
| `embedding_provider_id` | *(blank)* | The Ollama or OpenAI-compatible provider to embed with; blank uses the first Ollama provider |
| `embedding_model` | `nomic-embed-text` | As the provider names it; must output 768 dimensions |
| `embedding_base_url` | *(blank)* | Replaces the provider's URL; blank uses the provider's own |
| `embedding_request_dimensions` | `false` | Ask an OpenAI-compatible provider to shorten its vectors to 768 |
| `embedding_batch_size` | `32` | Texts per request |
| `embedding_backfill_limit` | `2000` | Entries embedded per run |

The thread settings are under **Settings → Engine → Score stage → Story threads**, and inline on the `story-threads` and `narrate-story-threads` job rows in Engine → Jobs. They sit under Score because a thread is read in the queue that stage ranks.

| Setting | Default | What it does |
|---|---|---|
| `thread_window_days` | `21` | How far back an article can still be threaded |
| `thread_dormancy_days` | `14` | Days of silence before a thread stops accepting articles |
| `thread_gap_days` | `7` | Most quiet days between an article and the thread it joins |
| `thread_max_span_days` | `30` | Most days a thread runs from its first article to its last; later articles start a new thread, and merges may not exceed it |
| `thread_min_body_chars` | `400` | Below this an entry is treated as a bulletin row |
| `thread_join_similarity` | `0.84` | Bar to the closest article, with a shared entity |
| `thread_join_similarity_no_entity` | `0.90` | Bar without a shared entity |
| `thread_seed_similarity` | `0.84` | Bar between unthreaded articles to start a thread |
| `thread_duplicate_similarity` | `0.90` | At or above this, an article is an echo |
| `thread_merge_similarity` | `0.90` | Two overlapping threads this close become one |
| `thread_merge_similarity_shared_entity` | `0.85` | The merge bar for a chapter-sized thread sharing two key actors, malware or CVEs with a bigger one |
| `thread_sweep_limit` | `1500` | Articles examined per sweep; keep it above the number published inside the gap window |
| `thread_min_entries` | `3` | Articles needed to start a thread |
| `thread_min_sources` | `2` | Distinct outlets needed to start a thread |
| `thread_narrate_limit` | `10` | Threads given a written timeline per nightly run |
| `thread_signals_enabled` | `true` | Let thread membership answer the echo and convergence signals |

The constants in capitals above (`SAME_SOURCE_LIMIT`, `CENTROID_MARGIN`, …) are in `backend/app/intelligence/story_threads.py` and are not settings.

## Operations

**Prerequisite: an embedding model on the embedding provider.** On Ollama, pull it on the host:

```bash
# on the Ollama host
ollama pull nomic-embed-text   # about 274 MB
```

On a hosted OpenAI-compatible provider, choose it under Settings → AI Configuration → Embeddings and set `embedding_model` to a model it serves, for example `openai/text-embedding-3-small` on OpenRouter or `text-embedding-3-small` on OpenAI, with **Request 768 Dimensions** on, since those output 1,536 numbers unless asked for fewer. A model that can only output some other size cannot be used: the column holds 768. Without a working model every sweep logs a failed batch and embeds nothing.

**The thresholds are tuned for nomic-embed-text.** Another model spreads cosine similarity differently, so after a switch, check a day of threads and adjust the similarity bars below. Changing `embedding_model` re-embeds the whole archive (sweeper queue 2), which a paid provider bills.

**Keep models loaded (Ollama).** If the Ollama server unloads a model after each request, every AI call pays the full load time before its first token, and each embedding batch can push the chat model out of memory. A per-request `keep_alive` (the `story_thread_spine` assignment sends `30m`) has no effect if the server pins its own default, so set it on the server:

```bash
# in the Ollama service environment
OLLAMA_KEEP_ALIVE=30m   # or -1 to never unload
```

nomic-embed-text is small, so it and a 9B chat model fit in memory together on an 8 GB card, but only if the server keeps both loaded.

**The output schema controls timeline quality.** The timeline prompt sets `maxLength` on every string and an `enum` on `kind`. Without those limits a small local model can write a long summary, hit the token ceiling and never close its JSON. With them, a valid timeline takes about 300 tokens. Local models need the schema to enforce brevity; asking in the prompt is not enough. The assignment's output ceiling is 2,000 tokens. Narration is optional: threads show their heuristic timeline whether or not a model answers, and `ensure_spine` falls back instead of failing.

**First run on an existing archive.**

1. The `db` service is built from `db/Dockerfile`. On a host that has never built it, build it once by hand before the automatic update does, so a failed build (no network, no disk) is seen at once:
   ```bash
   # on the production host
   docker compose -f docker-compose.prod.yml build db
   docker compose -f docker-compose.prod.yml up -d db   # about 30 s of downtime; the data volume is untouched
   ```
2. Migrations run automatically when the API container starts.
3. Make sure **Entry Embeddings** is on (Settings → AI Configuration → Embeddings, or the `embed-entries` job row).
4. Let `embed-entries` work through the archive. At the default limit it embeds about 8,000 entries an hour, newest first, so threads form on recent news within the first hour. Raising `embedding_backfill_limit` finishes sooner but loads the embedding provider more (a local GPU, or a hosted API's rate limit).
5. `story-threads` runs every two hours with no intervention. Keep `thread_sweep_limit` above the number of articles published inside `thread_gap_days`, or re-checks crowd out new arrivals (guard 6).

**Expect one round of tuning.** The right thresholds depend on the feed mix, so they are settings. A bar set too low gives threads whose articles share only a topic. A bar set too high splits one story across several threads; try lowering `thread_merge_similarity` before lowering the join bars.

**Related docs:** [engine.md](engine.md) (signal scoring and the Radar queue), [data-model.md](data-model.md) (tables), [entries.md](entries.md) (where an entry meets its thread).
