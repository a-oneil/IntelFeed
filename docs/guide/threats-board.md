# The Threats board

The Threats board, at **Workbench → Threats**, helps you decide what to write
a detection rule for this week. It ranks recently reported threats, gives each
row one suggested action, and shows how it computed the rank. This page
explains how to read a row, why it ranks where it does, and what its button
does.

![The Threats board listing ranked threats with AI summaries or lead headlines, story and outlet counts, and next-step actions](../assets/screenshots/threats-board.png)

## The controls

- **Tabs: All, Actors, Malware, Vulnerabilities.** The first three show the
  same board filtered by type. **Vulnerabilities** is a separate view (see
  [below](#the-vulnerabilities-tab)). The tab is saved in the page address, so
  you can bookmark it.
- **Window: 7d, 14d, 30d.** How far back "recently reported" goes. Everything
  on the board, including the rank, is computed over this window.
- **Open / Handled.** The board starts on **Open**. **Mark handled** on a row
  moves it to Handled. If a new technique is reported, the row returns to
  Open by itself. **Reopen** moves a handled row back.

## Reading a row

A row shows four things: the threat, the story, a line of facts, and a button.

**The story** is a short summary of what was reported. If there is a nightly
AI brief for the threat, you see that, written only from articles in the
window. Otherwise you see the lead headline, its outlet, and whether that
outlet reported it first.

**The facts line** looks like `3 stories · 17 outlets · 4 new TTPs · 12 on
record`. The board counts *stories*, not outlets, so many outlets repeating
one report count as one story. See [Story threads](story-threads.md).

**The button** names the action to take, based on what your rule library
already has:

| Button | What it means |
| --- | --- |
| **Draft detection rule →** | No rule covers this yet. Write one from the reported techniques |
| **Extend *N* rules →** | Rules already cover this threat. Add the newly reported techniques |
| **Review *N* rules →** | Rules reference this threat. Compare them with what was reported |
| **Audit *N* known TTPs →** | Coverage looks current. Check it against all known techniques |
| **Adopt *N* ready rules →** | Matching rules can run on the logs you collect today |
| **Rules need telemetry →** | Rules exist, but they need logs you do not collect yet |
| **Read the story →** | A story that does not name an actor, malware or CVE yet. Read it and identify it |
| **Merge duplicate** | This row is a duplicate of another threat |

The button opens the threat's profile (for a CVE, its **Detection** tab),
where the coverage view and the [rule tools](detection-rules.md) are. A story
row opens its thread instead. *Adopt* and *Rules need telemetry* only work if
your [Telemetry Sources](workbench.md) list is filled in. Without it, the
board cannot tell which rules can run.

## The drawer

Click a row to open it. It has three columns:

- **Articles** (or **Coverage**, when stories were grouped): the articles
  behind the row, with outlet, date, and how many techniques each one names.
  Each opens in the reader or at the source.
- **New techniques this window**: techniques not known for this threat before
  the window began.
- **Why this rank**: the score and what it is made of: stories, outlets, new
  techniques, usable indicators, and the rules that match the threat.

A story row shows **Extracted so far** in place of the middle column.

When a threat has a story behind it, the drawer may also show **Precedent**:
the most similar past story, with a percentage match. It shows whether a
similar story has been seen before.

The board shows **no coverage percentage** on purpose. Counting how many of a
group's techniques have some rule tagged with them comes out near 90% for
almost every actor, which is not useful. Open the rule list and check it.

A row marked **"Excluded from the ranking: this is a category name, not a
threat"** is a general word the extractor mistook for an entity. An admin can
clean it up in the Engine console. It is not a threat.

## Stories with no name yet

Some stories do not name an actor, malware or CVE. If one still has something
you could act on (a technique, an observable, or a product you follow), it
gets a row tagged as a story. Its button is **Read the story →**, which opens
the thread in a reader beside the board. The same thread is in the
[Priority sort](priority-queue.md). It has no rule list, because there is
nothing to match rules against until something names it.

## The Vulnerabilities tab

This tab ranks CVEs by how much they are being exploited, not by how much
they are reported. Being in CISA's KEV list (known exploited) raises a CVE the
most, then a high EPSS score (the predicted chance of attack), then a known
exploit. The drawer shows the exact boost for each row. A CVE in a product in
your stack is raised further.

Your **stack** is the set of vendors and products you follow:

- **Manage stack**, at the top right of this tab, lets you follow vendors and
  products.
- The filter above the list narrows it to **All**, **In your stack**, **KEV**,
  **EPSS ≥ 50%** or **No rule**.

## Where to go next

- To group a threat into an investigation, see
  [Campaigns and reports](campaigns-and-reports.md).
- For the same kind of ranking applied to articles, see
  [Priority sort and watching](priority-queue.md).

Next: [Writing detection rules](detection-rules.md)
