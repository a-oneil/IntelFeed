# Automation and AI

This page covers automation flows, which run tasks for you, and the copilot, an
AI assistant you can ask questions. The copilot and AI steps need an AI
provider set up by an admin; flows without AI steps work without one.

## Automation flows

Click **Automation** in the Reading sidebar. The sidebar shows it to admins,
and to every account when an admin sets **Settings → Users → Flow Editor
Access** to All users. Automation is a visual flow editor
(Node-RED, embedded on the page). A flow is a line of connected boxes, read
left to right: something happens, a filter decides, actions run.

The page has seven sections:

- **Editor**: where you build flows. Not shown on phones.
- **Templates**: ready-made flows for common cases such as alerting, digests,
  tagging and detection. **Add** creates a disabled copy for you to finish.
  The built-in system flows show **Installed** while they are in place.
- **Flows**: every flow, whether it is enabled, and who it acts for.
- **Activity**: every action flows took.
- **Events**: what IntelFeed is announcing right now. These are the events a
  flow can react to.
- **Webhooks**: addresses an outside system can post to, to start a flow.
- **Files**: what flows produced. Download, share with everyone or delete.

**Who can use it.** An admin chooses under **Settings → Users → Flow Editor
Access** whether the editor is for admins only or for all users. The same
setting covers the Templates, Flows, Activity, Webhooks and Files sections.
Events is open to everyone.

The editor is one shared workspace. Everyone allowed in sees and can change the
same flows, and every flow runs with admin rights. The person who last changed
a flow is its owner, shown as **Acts for** in the Flows list. The owner's tags,
read state and watches are the ones the flow reads and writes.

**Building a flow.** Drag nodes from the palette (the IntelFeed category has
the platform's own nodes), wire them, then click **Deploy**. Nothing runs until
you deploy. A flow can be turned off with its tab's switch.

The usual shape:

- **intelfeed in** starts the flow when something happens: an article finishes
  processing, a CVE's risk changes, an IOC appears, a watched entity is
  mentioned. Pick the event types. You can also filter by keyword or by minimum
  CVE severity (low, medium, high, critical) on the node.
- **intelfeed filter** holds the conditions: feed, words in the content, CVSS
  score, tags, read or starred state, priority score, signals, watched
  entities, captured IOCs. It has two outputs: match and no match.
- Action nodes: **intelfeed entry** (tag, star, priority, note), **intelfeed
  extract** (TTPs, CVEs, actors, malware, or detection rules already written in
  the article), **intelfeed ai** (run a saved prompt), **intelfeed collect**
  (Threats board, campaign, report), **intelfeed format** then **intelfeed
  webhook out** (Slack, Discord, any URL), **intelfeed email**, **intelfeed
  file**.
- For a schedule, Node-RED's own **inject** node runs a flow on a cron
  schedule. Wire it to **intelfeed entries** to gather a window of articles
  for a digest.

**Starting a flow from another system.** To let Slack, GitHub or another
system start a flow, open the **Webhooks** tab and choose **New webhook**.
Pick how requests are verified, then give the URL (and the secret, which is
shown once) to the other system. In the editor, start the flow with an
**intelfeed webhook in** node and pick the webhook from its list. Each request
the other system posts starts the flow with the request body in `msg.payload`.
The other system gets a plain "received" answer straight away, so a flow that
needs to reply sends its own request afterwards. A request may be up to 5 MB
unless an admin changes the limit. See
[Inbound webhooks](../automation.md#inbound-webhooks).

### Worked example

> **Tell Slack about critical CVEs**
> intelfeed in (event `entry.pipeline_completed`, Min CVE severity: critical)
> → intelfeed extract (detection rules)
> → intelfeed entry (add tag `critical-cve`)
> → intelfeed format (Slack) → intelfeed webhook out

An article about a critical CVE is then tagged, any detection rules written in
it are saved, and Slack gets a message.

### Building flows with Claude

With the `intelfeed` skill, or in the copilot, you can ask Claude to build a
flow. It reads the templates and the installed node types
(`list_automation_templates`, `list_automation_node_types`), then creates the
flow as a new, disabled tab (`propose_automation_flow`). Open the tab in the
editor, check it, fill in anything it needs such as a webhook URL, and enable
it. Claude can also change, enable, disable or delete a flow
(`update_automation_flow`, `delete_automation_flow`) and read the activity log
to check that a flow works (`get_automation_activity`). You need flow editor
access, and you become the owner of any flow it creates or changes. The skill's
node reference is `claude/skills/intelfeed/references/automation-flows.md`.

### Before you enable it

**Start small.** One missing filter can turn two messages a day into two
hundred. Deploy with a harmless action first, such as adding a tag, and watch
the **Activity** tab before wiring up the notification.

**Watch the activity.** The **Activity** tab shows every action flows took: the
action, the kind, the flow, the time, status and duration. A node that fails
also shows the error in the editor's debug sidebar.

If the Editor tab is blank or says it is not reachable, see
[Troubleshooting](troubleshooting.md#the-editor-tab-is-blank-or-says-it-is-not-reachable).

### API tokens

**Settings → Account → API tokens** creates a long-lived key for a script or
another service, such as a SIEM reading the event stream. Give it a name, pick
what it may do (read the API, write to the API, read the event stream, run AI
prompts, run tools) and when it expires (Never, 30 days, 90 days or 1 year).
The token is shown once, so copy it then. It signs in as your account and can
never do more than you can. **Revoke** stops it at once.

## The copilot

A chat panel that docks on the right of every page. Open it with the
**Copilot** button in the header, or `Ctrl+Shift+K` (`⌘⇧K` on a Mac).

It uses tools to search your articles, look up entities and read these docs,
each one listed as a step under the reply. An answer with no steps came from
the model alone, not your data.

**Context.** A pill shows what it is looking at, such as the open article.
**Ask Copilot** buttons open it focused on one thing. Remove the pill to ask
about everything.

**Changes need confirmation.** The copilot can do most things you can do: make
a campaign, add a note or tag, watch an entity, and (for admins) merge or
delete. It only proposes them. Each change shows as a card with the exact
action and its details, and nothing happens until you click **Confirm**.
Deletes and admin-only changes get a warning line. It never gets tools your
account cannot use.

**Conversations** are saved. **History** reopens old ones. **Share** makes a
public read-only link (see [Notes and sharing](notes-and-sharing.md#share-links)).

**On the documentation page**, a second copilot, "Ask about IntelFeed", answers
"how do I…" questions from the guide and developer docs and cites its page.

Good uses: "what's trending in the last 24 hours", "which CVEs in my feeds are
known to be exploited". Check numbers, attribution, and anything going into a
report.

## AI features elsewhere

- **Article summaries** above the article text in the reader.
- **Daily summaries** on the day dividers. These are shared, so regenerating
  one uses AI for everyone.
- **Entity extraction** when articles arrive, which fills profile pages.
- **The AI panel** (`a`) in the reader, with tasks to run on the open article
  and **Ask Copilot**.
- **Report and rule drafting**, covered in
  [Campaigns and reports](campaigns-and-reports.md) and
  [Writing detection rules](detection-rules.md).

## Your own key

If your admin allows it, **Settings → My AI** lets you add your own AI key, of
the types your admin allows (for example OpenAI-compatible, Claude API or
Ollama). Tasks you start yourself (copilot, rule drafts, summaries, reports) can then
run on your key.

- Set a default key, or pick one per task. **Instance default** sends that task
  back to the instance's provider.
- The page shows this month's spend and today's requests. Set your own monthly
  cap, and turn off **Fall back to the instance's providers** if you do not
  want the instance's providers to handle your tasks.

Two limits:

- The copilot has the same tools on your key as on the instance's. The one
  exception is an OpenAI-compatible key with **Tool calling** turned off; the
  dock then shows **no tools**.
- Automation flows, share links and background processing never use your key,
  even under your name. Each result says who answered: your key, the instance,
  or a fallback and why.

## Providers and cost (admin)

**Settings → AI Configuration** has four tabs:

- **Providers**: the AI services the instance can use.
- **Prompts**: the editable instructions for each task, and which provider and
  model runs it.
- **User keys**: whether people may add their own keys (Off, Optional or
  Required), which types, whether private network addresses are allowed, the
  daily limits (per user's own key, per user on the instance's providers, and
  per share link), which prompts a personal key may answer, and everyone's keys
  (you can disable or delete them, not use them).
- **Cost Dashboard**: tokens and spend per provider, task and person, split
  between the instance and people's own keys.

Run everything locally on Ollama, on a hosted API, or a mix: cheap bulk work on
a local model, analysis on a stronger one.

**Adding a provider does not turn AI on by itself.** Each prompt needs a
provider and a model. The AI step in the onboarding tour tests the provider and
assigns the prompts for you. After that, use the **Prompts** tab:

- **Quick setup** points whole groups of prompts at a provider in one step: one
  provider for everything, a split (articles on a cheap model, the rest on a
  stronger one), only what people click, or a provider per group (**Custom**).
  Prompts on a model of their own stay put unless you tick **Also move prompts
  that have their own model**.
- **The table** groups prompts by what makes them run: every new article,
  scheduled jobs and Engine reviews, clicks in the reader, the copilot, and
  reports and automation flows. Each row says when it runs and where: **Group's
  choice** means the model picked for the group in Quick setup or, if none was
  picked, the one most of the group uses. Tick rows to change several
  at once.
- **The switch** on a row turns a prompt off everywhere. For a scheduled prompt
  it turns its job off as well, once no other prompt uses that job.
- **Click a prompt** to open its page: **Prompt** (the editor, variables and
  output schema), **Settings** (Runs on, When it runs, output tokens, tools, where
  it shows), **Try it** (render it against an article and run it) and
  **History**.

Tasks that use tools, such as the copilot, run on any provider type: Claude
Code, the Claude API, OpenAI-compatible and Ollama. An OpenAI-compatible
provider has a **Tool calling** switch in its Configure panel; turn it off for a
local server that handles tools badly, and those tasks can't be assigned to it.
On the copilot's page in **Prompts**, **Skip Confirm for** picks low-risk
changes, such as notes and tags, that run without confirmation. It is empty by
default; deletes and admin-only changes always ask. The copilot on the
documentation page only looks things up.

On the Cost Dashboard, a copilot on a flat-rate sign-in shows what the tokens
*would* cost at API prices, not a real charge. The real limit is the plan's
quota.

If extraction repeats the same mistake, adding one sentence to its prompt
usually fixes it.

Next: [Notes and sharing](notes-and-sharing.md)
