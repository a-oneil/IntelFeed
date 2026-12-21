# Reading and triage

This page covers the three panes, the reader, the keyboard, and how to clear
a large unread list quickly.

![The reader with an article open: an AI summary with CVE and KEV chips, entity links underlined in the body, and the entry list beside it](../assets/screenshots/reader-article.png)

*An article open in the reader. Entities in the body are already linked, and
the summary above the text is made when the article arrives.*

## The layout

```
┌───────────────┬─────────────────┬──────────────────────┐
│  SIDEBAR      │  ENTRY LIST     │  READER              │
│               │                 │                      │
│  Reading ⇄    │  One row per    │  The article, with   │
│  Workbench    │  article        │  entities linked     │
│               │                 │                      │
│  Read, Saved, │  Day dividers   │  Intel / AI / notes  │
│  Tools, Saved │  and summaries  │  panels beside it    │
│  searches     │                 │                      │
│  Feeds        │                 │                      │
└───────────────┴─────────────────┴──────────────────────┘
```

Drag the pane edges to resize them, or collapse the sidebar. On a phone the
panes stack (see [On a phone](#on-a-phone)).

## The sidebar

The **Reading / Workbench** switch at the top changes what the sidebar lists;
switching to Workbench takes you there. In Reading mode you get:

- **Read**: **Unread**, with the number of unread articles.
- **Saved**: **Bookmarked**, **Starred** and **Watched**.
- **Tools**: **Automation**, a shortcut to that page.
- **Saved Searches**: see [Searching](searching.md).
- **Feeds**: your categories and feeds, with unread counts. The buttons above
  search your feeds, add a category, open **Ingest** (add content by hand), and
  add a feed (**+**). Categories are ordered by unread count.

## The entry list

One row per article. Unread articles have a dot.

**The toolbar.** **Mark read** opens a menu: **All in this view**, **Above the
selected entry** (`Shift+M`) or **Older than today**, each with the number of
unread articles it marks. "This view" means exactly what the list shows, so on
Starred it marks only starred articles. Every bulk mark leaves an **Undo**
toast for 10 seconds. On the right: **Hide read**, **Auto-read** and **Focus**
(an orange dot means on), the **Priority** cut-off, the sort, and the view
icons (Magazine, Expanded, Compact, Table). When the list is narrow, as with
the reader open, Collapse all and the sort move into **⋯** first, then the
switches and the cut-off; the view icons stay. A dot on **⋯** means a switch
inside it is on.

**Focus** keeps the full row or card for the articles and stories that count
as priority and shrinks the rest to one line.

**Priority** sets where priority starts in your own list. Left on Automatic
it follows the system's threshold. Open it and move the slider anywhere from
0 to 10 to choose your own: rows scoring that or higher show their score,
rank first under the Priority sort and keep the full row under Focus. At 0,
every scored row is priority. An article you open shows the same score and
"Why this ranked" card as its row. It changes only your view of the Unread
list and the reader; scores, and everyone else's lists, stay as they are. A
feed's or folder's own list and search results still use the system's
threshold. **Reset to automatic**
goes back to the system's value.

**Day dividers** split the list by day. Their chips sum up the day: actively
exploited CVEs mentioned, an entity first seen that day, the top technique, the
most targeted sector and the top CVE. Click a chip to filter that day by it;
the **?** chip explains them. A divider button marks the day read.

**Day summaries.** **Summarize day** (or **Catch me up** for today) asks the AI
for a short brief. The divider shows its first paragraph; **Read the full
summary** opens the rest, with a column beside it: links to the summary's
sections at the top, then **In this summary**, every entity the summary
mentions, grouped by type, with how often each is mentioned (countries fold
into one line). In the
text only the first mention of each entity is underlined, and countries are
not; hover an underlined name or a column entry for its profile. The summary
of the unfiltered list is shared: once anyone makes it, everyone sees it, and
**Regenerate** in the **⋯** menu spends AI tokens again. A summary of one feed
or category is yours alone.

**Selecting several articles.** Tick the checkboxes, then use the toolbar:
**Mark Read**, **Mark Unread**, **Star**, **Bookmark**, **Tag**,
**Extract Intel**, **Export**, **Export Bundle**, **Summarize**,
**Ask Copilot**, **Report** and **Hide**. **Cancel** (or `Escape`) clears the
selection.

## The reader

The toolbar, left to right: previous and next, bookmark, star, mark read, the
**Aa** menu (text size and layout), and **More** (**Export**, **Share**,
**Find in article**, **Read aloud**, **Translate to English** and
**Open original**). The panels sit in a tab strip on the reader's right edge:
**AI**, **Campaign**, **Contents**, **Intel**, **Notes**, **Report**,
**Rules**, **Tags**, then **Pipeline**. On a phone they are in the toolbar's
**Panels** menu.

**Linked entities.** Hover or click a highlighted name for a card with a
summary and **Profile** (open its page),
**Search**, **Copy**, **Enrich** and **Wrong?**. This is the main way to move
between articles and profiles.

**Panels.** `w` opens **Intel**: everything linked to this article, with
**Extract All**. `a` opens **AI** (summary and analysis). `n` opens your
notes. **Rules** lists the detection rules for the article; when it has none,
**Generate rules** drafts some. **Campaign** adds the article to a campaign,
or creates one and adds it.

**Find in article.** `Ctrl+F` / `⌘F` searches inside the open article.

**Read aloud.** With the **Natural voice (server)** setting, the server makes
the audio with the engine an admin picked (Google Gemini, or Kokoro on the
server): the first play takes a few seconds, later plays start at once. If no
engine is on, or it fails, the browser's own voice reads it. While the engine is stopped no new audio is made:
audio made earlier still plays, and anything else goes straight to the browser
voice with a note saying why. Switch voices in
**Settings → Reading**.

### Stories

A story groups the articles about one event. It opens in the same reader with
the same bar: previous and next, **Bookmark**, **Star**, **Read** and **⋯**,
the same keys, and the panels **AI**, **Contents**, **Intel**, **Notes** and
**Tags**.

- **Star**, **Bookmark** and **Tags** apply to the story itself, not to its
  articles. Starred and bookmarked stories show in **Starred** and
  **Bookmarked** beside the articles, placed by the date of their newest
  article.
- **Read** marks every article in the story read; **Unread** marks them all
  unread. A story counts as read when none of its articles are unread, so a new
  article joining it makes it unread again.
- **Contents** jumps to the summary, **New for you** (when the story has
  unread articles), the timeline, coverage and **Related stories**.
- **Intel** lists every entity named across the articles, grouped by type, with
  how many of the articles name it.
- **AI** shows the story's summary and timeline, then each article's saved AI
  analysis (open an article's row to load it).
- **Notes** holds your notes on the story, then your notes on its articles;
  click an article's title to open it.
- **⋯** has **Share**, **Add to report…** (every article in the story),
  **Copy link to story** and **Hide this story**.

`j` and `k` step onto story rows like any article, and keep working while a
story is open.

### If something is linked wrongly

Linking is sometimes wrong, such as "apt" in a sentence about package
managers. Open the entity's card and click
**Wrong?**. The options go from narrow to wide:

- **Wrong for this article**: removes this one link.
- **Not a name for …**: the matched alias isn't a real alias for this entity.
  Shown only for alias matches.
- **Wrong type: convert**, **Duplicate: merge into…** and
  **Unlink from every article**: admins only.
- **Never match "…" anywhere**: this word is never linked again, to any entity.

Pick the narrowest option that's true. These choices change future linking.

For an observable (an IOC such as an IP, domain or file hash), the menu offers
**Wrong for this article: remove sighting**, and for admins
**Never capture "…"**.

## Keyboard

| Key | Action |
|---|---|
| `j` / `↓` | Next article or story |
| `k` / `↑` | Previous article or story |
| `o` / `Enter` | Open the original article |
| `s` | Star / unstar |
| `b` | Bookmark / remove bookmark |
| `m` | Toggle read / unread |
| `Shift+M` | Mark everything above the current entry as read |
| `x` | Select or deselect the current entry for bulk actions |
| `t` | Tags panel |
| `e` | Export as markdown |
| `w` | Intel panel |
| `a` | AI panel |
| `n` | Notes panel |
| `/` | Search |
| `Ctrl+K` / `⌘K` | Commands (same as typing `>` in the search box) |
| `Ctrl+Shift+K` / `⌘⇧K` | Open or close the copilot |
| `Escape` | Close the reader, search or panel |
| `?` | Show the shortcuts in the app |

`Shift+M` is the fastest way to clear a list: skim with `j`, stop at the first
article you need, press `Shift+M`, and everything you skipped is marked read.

## Starred vs bookmarked vs tagged

- **Star**: an article to come back to today.
- **Bookmark**: reference material to keep long term.
- **Tag**: a searchable label, such as `to-rule` or `false-positive`. Saved
  searches are often built on tags.

Stories can be starred, bookmarked and tagged too, from the story's own bar
(see [Stories](#stories)). The mark applies to the story, not to its articles.
A `tag:` search finds articles only: it does not find stories with that tag.

**Settings → Tags** lets you rename, recolor and merge tags, such as `to-rule`
and `to_rule`.

## Clearing a big inbox

When there are many unread articles and little time:

1. Open **Unread** and choose **Priority** in the sort menu. Under each day, the list puts the articles and stories that clear the priority threshold first, then that day's other rows under **Lower priority**. See [Priority sort and watching](priority-queue.md).
2. Work down with `j`. Star anything that needs a closer read.
3. Read the day summaries and divider chips instead of the remaining
   articles.
4. Go to the bottom and press `Shift+M` to clear the rest (or use the divider's
   mark-day-read button).
5. Open **Starred** and read those in full.

## On a phone

Swipe right from the left edge to open the sidebar, and left to close it. Tap
an article to open it full-screen; swipe right from the left edge to go back.
Swipe left on a row for star, bookmark and mark-read buttons. Pull down to
refresh.

Use a phone for sorting: star what needs a closer read and mark the rest read.

Next: [Searching](searching.md)
