# Users and access

This page is for whoever runs an instance for more than one person: sign-up,
invites, accounts, browsing without an account, and per-person feed lists.
Everything here is under **Settings → Users** and is admin-only, except the
first section.

## Roles

There are two roles: **user** and **admin**.

Everyone can read everything, add feeds, write notes, build campaigns and
reports, save searches and write detection rules. Admins can also manage and
delete feeds, and control AI configuration, users, the Engine and system
settings. See [Getting started](getting-started.md#your-account).

The **first person** to register becomes the admin; everyone after is a user. A
built-in `system` account signs automatic work and never appears in the user
list. To make a colleague an admin, edit
their account in **Settings → Users**.

## Controlling registration

**Settings → Users** has three switches at the top:

- **Account Registration**: on by default. Turn it off to lock the instance;
  the register page then says "Account registration is currently disabled".
  There is no "add user" button. To add someone to a locked instance, turn
  registration on while they sign up, then off again.
- **Invite Code**: a code the register page asks for. One is created when the
  first account registers. Clear it and anyone who can reach the register page can sign up.
- **Public read-only mode**: see [below](#letting-people-browse-without-an-account).

When a code is set, **Copy Invite Link** copies a register link with the code
filled in. Send that instead of the bare code.

The code is one shared secret, valid until you change it or turn registration
off. Treat it like a password and change it after a group has joined.

## Managing accounts

**Settings → Users** lists every account with its **Role**, **Status** (Active
or Inactive), **Feeds** (how many it subscribes to), **Last Login** and
**Created** date. For each one:

- **Edit**: change the username, role or active state, or set a new password
  (at least six characters).
- **Delete**: removes the account for good, after you confirm.
- **Act as**: use IntelFeed as that user, to clean up their feed list or
  settings for them. Shown for active accounts with the user role.

An inactive account cannot sign in, and an open session stops working on its
next request. Make someone **Inactive** when they leave to keep their name on
their notes.

An admin cannot remove their own admin role, or deactivate or delete their own
account. Ask another admin.

### Acting as a user

**Act as** swaps your session for the user's after you confirm. The app reloads
as them: their feeds, subscriptions, tags, settings and layouts. A frame around
the window and a bar at the bottom show whose account you are in and how many
minutes are left, with a button to return to your own account.

- Everything you change is saved to the user's account, as if they had done it.
  `audit.log` records each request under the user's name with your username
  as `impersonator`, and logs when the session started.
- The session lasts an hour and can't be extended. When it ends, or if you
  lose the admin role meanwhile, the app returns you to your own account.
- You have the user's rights, not an admin's: admin pages and settings are
  closed until you return.
- The user's password and their AI provider keys can't be changed while you
  act as them. The onboarding tour doesn't open.
- Only active accounts with the user role can be impersonated, never another
  admin. Signing out while acting as a user signs you out of both accounts.

## Letting people browse without an account

**Public read-only mode** (off by default) lets anyone who can reach the
instance look around without signing in.

Visitors see articles, entity profiles, story threads and the built-in
dashboards. They can't change anything, run AI, or see private work such as
notes, campaigns, detection rules, observables and reports. The header shows
**Sign in** in place of search, the copilot and Settings.

Turning it on publishes nothing by itself, because every feed starts hidden
from visitors. To show a feed, tick **Visible to visitors** in its **Readers**
pane. Manual uploads are never shown.

Full details: [Public read-only mode](../public-read-only-mode.md).

## Who may open the automation editor

**Settings → Users → Flow Editor Access** is `admins` by default. Set it to
`all_users` to let every active account open the flow editor, add templates,
read the Flows list and the Activity log, manage inbound webhooks and stored
files, and use the flow tools.

Every flow runs with admin rights, whoever built it. Opening the editor to all
users therefore lets every account do what an admin can do through a flow. Leave
it on `admins` unless you trust every account that far. Anyone who can open the
editor can also read the token Node-RED calls IntelFeed with, so rotate it
(`scripts/ops/nodered_token.sh`) when someone who had access leaves. See
[Automation and AI](automation-and-ai.md#automation-flows).

## What's personal and what's shared

- **Personal:** your read, starred and bookmarked state, the entities you
  watch, your saved searches and your dashboard layouts.
- **Shared:** entities and profiles, feeds and articles, notes and campaigns.
  Anyone can *read* any note, but only its author or an admin can edit it
  ([Notes and sharing](notes-and-sharing.md)).
- **Tags:** tag names are shared. A *global* tag has one set of assignments
  everyone sees; a *personal* tag's assignments are yours alone
  ([Settings and personalizing](settings.md#tags)).

## One feed list, or one per person

By default there is one shared feed list: a feed anyone adds is read by
everyone, and **muting** a feed hides it for everyone.

To give each analyst their own list from the shared pool, an admin turns on
**Per-user feed subscriptions** (**Settings → Engine**, **Feeds** view). Then:

- **Muting and unsubscribing are personal.** A non-admin who removes a feed is
  only unsubscribed; the feed stays for everyone else. A feed with no
  subscribers stops being fetched. An admin can still delete a feed for
  everyone.
- **Any user can import an OPML file** into their own list.
- **The Feeds column in Settings → Users** shows how many shared feeds each
  account reads and has muted.
- **New accounts** start with the same subscriptions as the earliest admin.

**Check your muted feeds before you turn it on.** Mutes made while the setting
is off are not recorded on anyone's personal list, so those feeds show up
again for everyone. Note which feeds are muted first, and mute them again
afterwards.

Next: [When something isn't working](troubleshooting.md)
