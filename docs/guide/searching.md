# Searching

This page covers the search box, the results page, filters and saved searches.

There is one search box, in the header on every page. Typing in it opens the
results page at `/search`.

![Search results for ransomware showing direct entity matches, grouped actors and malware, and a faceted filter rail](../assets/screenshots/search.png)

*One query returns both articles and entities, with filters to narrow by type.*

## The basics

Press `/` to jump to the search box. Then type what you are looking for:

- `ransomware` finds articles that mention it.
- `APT29` finds articles about APT29, and the APT29 entity itself. (An
  *entity* is a named thing IntelFeed tracks: a threat actor, malware, CVE and
  so on. See [Entities and profiles](entities.md).)
- `CVE-2026-1234` finds that CVE (a public ID for a software flaw) and
  everything linked to it.
- `LockBit builder` finds articles containing both words.

## Scope

The search box has a scope chip that reads **in: everything**. Click it, or
press **Tab** in the box, to cycle through the three scopes:

| Scope | Results |
|---|---|
| Everything | Entities, stories and articles |
| Workbench | Entities only |
| Feeds | Stories and articles |

The scope only changes what the results page shows. It starts on
**everything**, then stays where you put it, whichever page you search from.

## Direct matches vs mentions

Entity results come in two groups.

- **Direct matches** are entities whose name, alias or ID matches what you
  typed. Searching `lockbit` shows the LockBit group itself. The top one is
  expanded.
- **Mentions** are entities whose text refers to it, such as other actor
  profiles or detection rules that mention LockBit. They are grouped by type
  below the direct matches.

Articles that match are listed too, when the scope includes them.

## The filter rail

The rail on the left narrows the results. It has the scope, entity type (with
counts), **Matched on**, and, for articles: a date range, **State** (Unread,
Starred, Bookmarked, Has notes), **Feed**, **Content type**, **Tags**,
**Media** and **Language**.

Every box you tick is written into the search box as a filter. Tick
"Last 7 days" and "Unread" and the box gains a `date:` filter and `is:unread`.
You can see what the rail did, edit it by hand, and save it. Using the rail is
a good way to learn the query syntax.

On a phone, the rail opens from the **Filters** button.

## Field filters

You can mix free text with field filters. Some useful ones:

```
feed:nvd cve.severity:critical
# NVD articles that mention a critical CVE

threat_actor:APT29 date:>2026-01-01
# APT29 articles from this year

cve.kev:true cve.epss:>0.5
# Known to be exploited, and likely to be attacked

signal:under_reported sort:radar
# Stories IntelFeed thinks are under-covered, in priority order

rule.data_source:sysmon rule.tactic:persistence
# Persistence detection rules that use Sysmon logs

category:"Vendor Blogs" is:unread
# Unread articles from one feed category

is:starred NOT type:youtube
# Your starred articles, minus videos
```

The box suggests field names and values as you type. On the results page, the
**?** button opens the syntax help and **Builder** opens a visual query
builder. [Query language](../query-language.md) is the full reference.

`sort:radar` orders results by priority score, the same ranking the
[Priority sort](priority-queue.md) uses.

## Your notes are searchable

Notes show up as their own group of results. That includes notes on
articles, notes on entity profiles, and standalone notes from **Workbench → Notes**.

Each note result shows the sentence that matched, not the note's first line.
A note on an entity with no title is named after its subject, for example
"Note on CVE-2026-20262".

```
note:fortibleed          # title or body
note.tag:followup        # by tag
note.about:cve           # notes on CVEs
note.about:entry         # notes on articles
note.about:standalone    # notes not attached to anything
note.pinned:true         # pinned notes only
note.type:analysis       # entity notes of one type
```

`note.about:entry` also returns the articles the notes are on.

**Notes are shared.** Search shows notes written by anyone on the instance.
Only the author or an admin can edit or delete a note, but everyone can read
it.

## Stories are searchable

[Story threads](../story-threads.md) show up in their own section,
**Stories**, just above the articles. Like articles, they appear in the
**everything** and **feeds** scopes and not in **workbench**, and the entity
filters in the rail (entity type, **Matched on**) don't hide them. A story
matches on:

- its title
- its summary
- the name of one of its key entities: the actors, malware, tools, CVEs,
  products and technique IDs its articles mention most

So `lockbit` finds a story titled "Retailer confirms ransomware attack" when
LockBit is one of its key entities. Unless its title starts with what you
typed, a story is tagged with where it matched: "in title", "in summary" or
"in key entities". Stories that have gone quiet or closed are included.

Each story shows its status, how many feeds and articles cover it, when it was
last updated, and its summary. Click a story to open it in the reader beside
the results, the same way an article opens. An article you open from the
story takes its place in the reader, and closing the article goes back to the
story.

## Commands

The search box's `in:` chip has a fourth setting after `everything`,
`workbench` and `feeds`: **commands**. Set to commands, the box runs commands
instead of searching. Click the chip or press `Tab` in the box to move through
the settings. `Ctrl+K` (or `⌘K` on a Mac) goes straight to commands from
anywhere. Starting a query with `>` also switches to commands, the way VS
Code's command palette works.

With nothing typed, the list shows the entities and pages you visited
recently, then every command, grouped as **Run**, **Create**, **Go to**,
**Workbench** and **Manage**. Type to filter the list, for example `add feed`,
`create rule`, `threat actors` or `tags`. Use the arrow keys and `Enter` to
run one. `Esc` goes back to searching, and so does deleting a `>` you typed.
Admins also see admin pages such as the Engine console and Feed health.

Nothing in the query language starts with `>`, so a query that starts with it
is always a command. A `>` inside a filter, such as `score:>5`, is still a
search.

## The rule library has its own search

**Workbench → Rules Library** has its own search, because that page is only
about rules. You can filter by **Rule format**, **Severity**,
**Source repo**, **ATT&CK tactic**, **Technique**, **Threat actor**,
**Malware**, **Tool**, **Vendor**, **Product**, **Telemetry**, **Tags** and
**License**. The counts update as you filter. Ticking two values in the same
group shows rules that match either one.

Use `rule.` filters in the main search box when you want rules mixed with other
results. Use the library when you only want rules. See
[Writing detection rules](detection-rules.md).

## Saved searches

Run a query, click **Save**, and give it a name. It appears under
**Saved Searches** in the sidebar.

```
tag:to-rule is:unread                    # flagged for rule work, not yet read
category:"Vendor Research" is:unread     # one category, unread only
type:youtube OR type:podcast             # things to watch or listen to
signal:under_reported                    # what IntelFeed thinks is under-covered
```

The number next to a saved search is computed in the background, so it can
lag behind, and it stops counting at 5,000. Opening the saved search runs the
real query, so the results are current.

Next: [Entities and profiles](entities.md)
