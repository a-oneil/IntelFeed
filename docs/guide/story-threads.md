# Story threads

A story thread gathers one developing story, covered by many outlets over
several days, into a single row. This page explains where thread rows appear
and how to read one, for example a row that says "11 outlets · 23 articles ·
6 new".

**Prerequisite:** threading is off until an admin turns it on, and it needs a
reachable Ollama server. See [Check that threading is on](#check-that-threading-is-on).

The same story often arrives many times: the first report, a follow-up with a
new indicator, then a dozen outlets repeating the first one. A **story
thread** holds all of that together: the story, its articles, and a short
**timeline** that lists what changed in each update.

## Check that threading is on

Threads are built from article embeddings. If you never see a thread row, the
usual reason is that embeddings are off or have no provider to run on.

IntelFeed compares articles with an embedding model, so it needs a provider
that serves one: an Ollama server with the model installed (by default
`nomic-embed-text`), or an OpenAI-compatible provider such as OpenAI or
OpenRouter. An admin sets this under **Settings → AI Configuration →
Embeddings**: the **Entry Embeddings** switch, the provider and the model.
Thread tuning is under **Settings → Engine**, in the score stage, under
**Story threads**. IntelFeed works through the backlog newest first, so
threads appear over the first few runs, not all at once. Setup details and
tuning are in the developer page [Story Threads](../story-threads.md).

Threading runs on a timer and can be up to about half an hour behind. A story
reported a few minutes ago may show as separate articles first, then be
grouped into a thread.

## Where you'll see one

- **The Unread list, under every sort.** A thread is one row in place of its
  articles. Sorted by date it sits where its newest article would; sorted by
  title, under its own title; sorted by read time, by all its articles
  together. Under the Priority sort it ranks by the score of its best article,
  in the same highest-first list as single articles. With Hide read on, it
  leaves the list once nothing new in it is unread.
- **The reader.** Open a thread row and the reader shows the thread (see
  below).
- **The Threats board.** The board counts *stories*, not outlets, so a wave of
  repeats counts once. A story with no named actor, malware or CVE still gets a
  row if it has something useful in it: a technique, an observable, or a
  product you follow. See [The Threats board](threats-board.md).
- **More like this.** Similar articles in the reader come from the same
  matching, or from shared keywords for articles not yet processed.
- **Briefings and scoring.** Daily briefings count each story once, so eight
  outlets covering one zero-day count as one development. An article grouped
  as a repeat is scored as one too (the *feed echo* signal in
  [Priority sort and watching](priority-queue.md)).

A thread has no page of its own. Its link, `/priority-queue?thread=<slug>`,
opens it directly, so you can bookmark it or paste it into a note.

## Reading a thread

**The header** shows the date range, the number of outlets, which outlet
reported it **first**, and the **yield**: how many techniques, CVEs and
detection rules came out of the thread's articles, and how many repeats were
grouped. Key entities are listed underneath and link to their profiles.

**The timeline** is the main part. It has one line per update to the story,
not one per article. Each line has a tag:

| Tag | Meaning |
| --- | --- |
| **First disclosure** | The first article on the story |
| **New technique** | A technique, tool or payload not reported earlier in the thread. Only an AI-written timeline uses this tag |
| **Peak coverage** | The day with the most coverage |
| **Update** | A later development |

Repeats are not listed on the timeline. Each line says how many repeats it
groups, and names the article it rests on with that article's score. "*N*
more articles" under a line opens the other articles from that part of the
story.

**New for you**, above the timeline, lists the articles you have not read,
strongest first, each with its score. It says when an article joined after the
timeline was written. The block is not shown once the story is read.

Every thread starts with a simple timeline that groups
articles by day and uses the top-scoring article as each day's headline. If an
AI provider is set up, a nightly pass replaces it with a written title, a
one-line summary and one line per update.

A story that runs three weeks or more also shows a bar per week, sized by
that week's articles. A blue bar is a week with a timeline entry; a grey bar
is a week with none.

**Coverage** lists the thread's articles with their scores, newest first and
grouped by week. Every week starts closed; click a week to open or close it. **Strongest** and **By outlet** show one
list in that order, and **Unread only** hides what you have read. The article
that reported first is tagged **first**. Repeats sit under the article they
repeat: click "+*N* re-reports" on its row to list them.

**Related stories**, at the bottom, are similar stories. They open in the same
pane.

Opening an article from a story puts **Story: …** at the start of the
article's bar, which leads back to the story. The arrows beside it step
through the story's unread articles, strongest first.

**Mark as read** at the top marks every article in the thread as read. That is
also how you clear a thread from the Priority sort.

**Share** in the **⋯** menu copies a public link to the story, the same as
**Share** on an article. Anyone with the link can read the story and each of
its articles without logging in. See [Notes and sharing](notes-and-sharing.md#share-links).

## "N new"

A thread row shows how many of its articles you have not read, leaving out
repeats. Beside the count it names the strongest of them, with that article's
own score and outlet. The score at the start of the row is the story's best
article, read or not.

## Why an article isn't in a thread

- It has not been processed yet (see the delay above).
- It is very short, or it is a templated bulletin, such as Linux distribution
  errata or CVSS bulletins. Feeds like these publish hundreds of near-identical
  posts, so they are kept out on purpose.
- It is a roundup. "CISA adds three flaws to KEV" names different products
  each time, so grouping roundups would create a false story.
- It is the only article on its story so far. By default a thread needs at
  least three similar articles from at least two different outlets. One outlet
  posting four times still counts as one outlet.

If threads group articles that do not belong together, or miss ones that do,
an admin can tune them. The settings are in the developer page
[Story Threads](../story-threads.md).

Next: [The Workbench](workbench.md)
