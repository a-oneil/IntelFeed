# When something isn't working

Common problems and what to do about them, most frequent first. Some fixes
need an admin; those are marked.

![The Engine console showing per-entry pipeline stages, from translate and autolink through scoring, AI analysis and adjudication](../assets/screenshots/engine.png)

*The Engine console shows what each processing step did with each article.*

## A feed stopped producing

A dead feed looks like a quiet week, so check rather than wait.

1. On the dashboard, the **Feed Activity** and **Feed Health** widgets show
   it. A bar that drops to zero and stays there means the feed has stopped.
2. Admins: **Settings → Engine**, **Feeds** view, shows each feed's last
   successful fetch, its errors and how reliable it has been.

The usual causes: the site moved its feed, a scraped site was redesigned, or a
login expired. Fix the URL in the feed's settings. For a scraper, check whether
the site now offers a real feed and switch to it. See
[Adding and managing feeds](feeds.md).

## An entity is linked to the wrong thing

For example "apt" in a sentence about package managers, or a product name that
is also an ordinary word. Open the entity's card in the reader, click
**Wrong?**, and pick the narrowest option that's true. See
[If something is linked wrongly](reading-and-triage.md#if-something-is-linked-wrongly).

These choices change future linking, so the widest option is not the safe
default.

## There are two pages for the same thing

Admins: open the **⋯** menu on either profile and choose **Merge…**. The
articles, relationships and aliases move onto the page you keep. You can only
merge two entities of the same type.

If the *type* is wrong (say, something saved as a tool that is really a
product), choose **Convert type** instead. Convert stops the AI from
re-creating the wrong version.

If you delete an entity, tick **Don't re-create it** in the delete dialog.
Without it, the AI or the autolinker may bring the entity back.

## An automation flow stopped firing

The **Activity** tab on the Automation page shows every call flows made.
Things to check:

- The flow is enabled. The **Flows** tab shows each flow's state.
- The event it waits for is arriving. The **Events** tab lists the newest
  events; filter by type.
- Look for failed rows in Activity: a flow can keep running while one node
  errors. The editor's debug sidebar shows each node's last error.
- The filter still matches. A flow that filters on a deleted feed or a removed
  tag never matches.

Before you redeploy an edited notification flow, make sure it will not send
one message per article. That can flood a channel.

## The Editor tab is blank or says it is not reachable

Work down this list. The first item needs an admin in Settings. The next three
need someone with access to the server. Their commands are for a production
stack; on a dev stack use `docker-compose.dev.yml` in place of
`docker-compose.prod.yml`.

- **Automation is not in the sidebar, or the page says "The flow editor is
  admin-only on this instance".** Flow Editor Access keeps your account out,
  and the sidebar hides Automation from an account it keeps out. An admin can
  open the editor to all users under **Settings → Users → Flow Editor Access**.
- **The node-red service is stopped.**
  `docker compose -f docker-compose.prod.yml ps node-red` shows its state.
  Start it with `docker compose -f docker-compose.prod.yml up -d node-red`.
- **The node-red container keeps exiting.** Its log says
  `NODE_RED_CREDENTIAL_SECRET is not set`. If the install has never had a
  secret, write one with
  `COMPOSE_FILE=docker-compose.prod.yml scripts/ops/nodered_token.sh --secret-only`,
  then run `docker compose -f docker-compose.prod.yml up -d node-red`. If it
  had one, put the same value back in `.env` instead: Node-RED cannot read
  its stored credentials with a different secret.
- **The service token is not set.** The container runs, but the editor cannot
  check who you are. Run `scripts/ops/nodered_token.sh`, then the command it
  prints.
- **You signed out in another tab, or changed your password.** Both end the
  editor's session. Reload the page.

The steps are in [Automation: setting it up](../automation.md#setting-it-up).

## The copilot isn't answering

- **A sign-in prompt in the copilot panel**: the CLI provider's sign-in has
  lapsed. An admin signs in again at **Settings → AI Configuration**:
  **Configure** on that provider, then **Sign in** on its sign-in card.
- **No provider set**: an admin needs to give the copilot task a provider
  and model under **Settings → AI Configuration → Prompts**.
- **Answers with no steps**: the copilot answered from the AI model's
  general knowledge, not from your data. Ask again more specifically. If it
  still does not use tools, the provider may not support tool calling.

## Search returns nothing for something I can see

- Check the **scope chip** in the search box. It may be limited to entities or
  to articles. Press **Tab** in the box to change it.
- Check the filter rail. Filters you picked earlier are written into the query
  and stay there.
- If one article is missing from search, the search index is out of date.
  IntelFeed repairs this by itself: failed articles are retried every five
  minutes, and a full check runs every night. Usually you only need to wait. Admins can run the **reconcile-meilisearch** job straight away from
  **Settings → Engine → Jobs** with **Run now**.

## A saved search shows the wrong count

The number next to a saved search is computed in the background, so it can
lag behind new articles. It also stops counting at 5,000. Open the saved
search to run the real query and see the right results.

## Entity profiles are empty

There are two different causes:

- **New instance**: profiles build up over time. They have little on day one
  and more after a few weeks. Nothing is wrong.
- **Enrichment off**: a CVE page with no severity or KEV status means the
  enrichment sources are off. An admin turns them on at
  **Settings → Engine → Enrichment**. NVD, EPSS and CISA KEV matter most.

## The Priority sort ranks badly for me

It needs steering:

- **Watch** the entities you are responsible for, and **mute** the ones that
  are noise to you (both on the entity's profile). This has the largest
  effect.
- **Write your intelligence requirements** (the standing questions you need
  answered) at **Workbench → Requirements**. Articles that match them rank
  higher.
- **Vote** with ▲ and ▼ on queue items to teach the ranking what is useful.

Give it a couple of weeks before deciding it is wrong. See
[Priority sort and watching](priority-queue.md).

## Images aren't loading

If the image proxy is on, the first view of an image is slower while your
server saves a copy. If the original image changes, you still see the saved
copy until it expires.

## Enrichment says rate limited

Each enrichment source has a limit on how many requests it accepts, and some
have a daily budget. A request over the limit waits a moment for capacity. If
there is none, the lookup stays queued and runs once the source has capacity
again (after a spent daily budget, the next UTC day). A source that answers
"too many requests", or keeps failing, is paused for a while (its own
Retry-After time, or a minute and growing). Scheduled jobs wait longer for
capacity. When a source refuses them they stop, keep what they did, and
continue on their next run (the run's details in the Jobs view say `stopped`).
NVD's public API is the usual cause. If it happens often, an admin can add an
**NVD API Key** under **Settings → Engine → Enrichment → Keys** to raise the
limit.

## Still stuck

Ask the copilot on the [documentation home](/documentation). It can search
these pages and the developer documentation. (On GitHub, start from the
[docs index](../README.md).)

Back to the start: [Using IntelFeed](README.md)
