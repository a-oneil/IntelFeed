# IntelFeed for Android

This page is for anyone who wants to install the Android app, or build and
release it. It covers what the app does, how to get it, how to build it, and
how CI publishes a new version.

The app is a native Android client (Kotlin, Jetpack Compose) for an IntelFeed
server. It talks to the same REST API as the web app and uses the same
accounts, feeds, entities, notes, tags and campaigns. The source is in
[`android/`](../android/).

The app has three tabs at the bottom, matching the web app's sidebar:
**Reading**, **Workbench** and **Search**.

- **Reading** is the article list. Tap its title (for example "Unread") to
  open the Reading sheet: Unread under Read, then Bookmarked, Starred and
  Watched under Saved, your folders and feeds, saved searches, Add feed and
  settings. Swipe an article right to mark it
  read or unread and left to bookmark it; press and hold it for star, add to
  campaign, share and select.
- **Workbench** opens on a hub grouped like the web Workbench sidebar:
  Notes and Reports, then Detection (with Threats), Entities, Intelligence
  and, for admins, Review. Type in its field to find a section, or search everything. Each
  section remembers its search and filters. Its filters are chips under the
  search field: tap one to choose a value, or its ✕ to remove it. Tap
  Workbench again to return to the hub.

Use **Open web editor** on a report or in a detection rule’s menu to continue
editing on your server. The web app also includes dashboards, automation,
copilot and administration tools.

---

## Get the APK

Each app version is published on the repo's
[Releases page](https://github.com/a-oneil/IntelFeed/releases) as
`android-v<version>`, with the installer attached as `IntelFeed.apk`.

1. On the phone, open the release and download `IntelFeed.apk`.
2. Allow installs from the browser when Android asks. The app is installed
   from a file (sideloaded), not from the Play Store.
3. Open the file. A new version installs over the old one and keeps your
   login and settings.

The app shows its version at the bottom of **Settings**, for example
"IntelFeed for Android 1.8 (build 9)".

Once a day the app asks GitHub for the newest release
(`notifications/AppUpdates.kt`) and, when it is newer than the installed
version, posts one "IntelFeed <version> is available" notification; tapping it
opens the release page. The request goes straight from the phone to
`api.github.com` with no token, so it works signed in or not. Settings → **App updates** turns the notice
off and has a "Check for an app update" button.

Every CI run of the `android` job also attaches the APK it built to the run
as an artifact named `IntelFeed-<version>-apk`, kept for 30 days. Use that to
try a build from a PR that is not merged yet.

---

## What the app does

| Area | What is there |
| --- | --- |
| **Sign-in** | Server address plus username and password (`POST /api/auth/login`). The app refreshes its token when the server answers 401. There is no built-in server: you type your own instance's address. |
| **Reading** | Unread is the main list (`GET /api/entries/reading-list`): every feed, with stories as single rows among the articles. Its ⋮ menu sorts by Priority, Newest or Oldest and holds Hide read and "Priority: Auto", the account's "Priority starts at" floor (0–10, saved with `PATCH /api/auth/me/settings` and shared with the web). Under Priority each day lists the rows that clear the floor by score, then a "Lower priority" divider and the rest by date. Bookmarked, Starred and Watched, the folder and feed tree with unread counts, articles grouped by day with intel chips and the day's saved AI summary (its TL;DR inline, "Read the full summary" for the rest), list and grid layouts. Mark read or unread, star, bookmark, mark all read with Undo for 15 minutes, bulk actions. Settings › Feed rows adds a two-line snippet under each title. On a server without the reading list the main list is the plain article list and Priority is not offered. |
| **Reader** | Cleaned-up article HTML with the AI summary card (the current entry analysis, with its model and age) and the matched requirements and first entities in a strip under the title; glossary terms get a dotted underline and entity names a solid one in their type's color, as on the web; "In this article" lists every entity (actors, malware, CVEs, CWEs, TTPs, vendors, products, tools, countries, observables, mitigations), similar coverage, the matched requirements and why the article is ranked. Entity previews, notes, tags, add to campaign, share, open in browser. Podcast audio plays in the article and carries on in the background with the system's media controls (`media/PlaybackService.kt`): back 15 seconds, forward 30, speeds from 0.75× to 2×, and a position saved to the server, so an episode resumes where it was left here or on the web. Telegram photos, audio and videos show in the article; a YouTube video opens in the YouTube app or the browser. Previous, next, star, bookmark, read aloud and add note sit in a bar at the bottom. |
| **Read aloud** | Text-to-speech on the phone with the engine and voice chosen in Android's text-to-speech settings (`ui/reader/ArticleSpeaker.kt`); an article in another language uses the engine's voice for that language. Reading speed is set in the app. URLs, hashes and code are rewritten so they read sensibly. |
| **Translation** | Translation on the phone with Google ML Kit (`util/ArticleTranslator.kt`). Language models download the first time you use them. |
| **Search** | Unified search (`POST /api/search/unified`) with autocomplete, search operators and saved searches. |
| **Entity profiles** | Descriptions, mentions over time, timelines, relationship graphs, story threads, watch modes and entity notes. Open a relationship to read its evidence and per-article reviews. Open History on a detection rule to inspect saved versions and upstream commits. |
| **Story threads** | Open a story from its row in the list, an entity's Timeline or a similar-article link. The page follows the web story reader: status and date range, who reported it first, summary, stats, entity chips with mention counts, New for you (unread articles, strongest first), the timeline, coverage sorted Newest, Strongest or By outlet with re-reports under the article they repeat, and related stories. Bookmark, star and tag the story itself, mark it read, or share a public link to it. Notes lists the notes on the story and, each under a link to its article, the notes on its articles; you can add, edit and delete them there. |
| **Threats** | Review related threats, stories and CVEs by state (Open, Tracked, and Handled, which also lists dismissed threats) and time window, open the reporting, track, close or dismiss a threat, or draft and download its hunt pack. |
| **Workbench directories** | Browse and filter actors, malware, vulnerabilities, techniques, weaknesses, observables, tools, vendors, products, countries, detection rules, campaigns and mitigations. The ATT&CK matrix, ransomware tracker, watchlist and telemetry notes each have their own section. Notes lists article, story, entity and telemetry source notes together, most recently updated first, with search and a source filter; tap one to open its article or entity. |
| **Reports** | Read reports and share or revoke a public link when the marking allows it. |
| **Review** | Admins can inspect the proposal queue, entities, unreviewed relationships and decision history, including the evidence and the person or process behind a decision. |
| **Requirements** | The server's intelligence requirements and the articles that match them. |
| **Alerts** | Background notifications, checked about every 15 minutes (`notifications/IntelNotificationWorker.kt`): new unread articles in your campaigns and saved searches, and every unread article or story at or above the score set in Settings (default 9.5), read from the ranked queue (`GET /api/entries/priority-queue`). Only articles published in the last 2 days alert, so an older one that arrives late or rises in score stays in the list without a notification; a story goes by its newest article. A saved search alerts for every new unread match, newest first; the first check of a new or edited search only notes what already matches. Each article or story alerts once; a story doesn't alert again as it grows. An article the server hasn't checked against story threads yet (`awaiting_story`) waits for the check, up to 3 hours, so it alerts with its story rather than on its own. When a story forms out of articles that already alerted, the ones still in the notification shade are replaced by one silent story notification. Tapping one opens the article or story. The same check reads the leak-site postings that hit your watchlist (`GET /api/ransomware/disclosures` with `watched_only`: watched organizations, groups and sectors) and notifies for each one the server stored since the last check, once per posting: up to three get their own notification and the rest are counted in one more (`notifications/DisclosureAlerts.kt`). Tapping one opens the Workbench's Ransomware tracker. The one Notifications switch in Settings covers every kind of alert. |
| **Share to IntelFeed** | Share an http(s) link from a browser and pick "Add to IntelFeed". After you confirm, the app adds the page as an article (`POST /api/entries/ingest/url`). |
| **Languages** | English, Spanish, French, German, Ukrainian, Russian, Chinese, Japanese, Portuguese and Italian (`ui/i18n/AppStrings.kt`, and `ui/i18n/WorkbenchStrings.kt` for the Workbench). |


---

## Security

- **Tokens.** The login tokens are stored encrypted, with a key held in the
  Android Keystore (`data/local/TokenCipher.kt`). Backups and phone-to-phone
  transfer of that file are turned off (the manifest and the backup rules in
  `res/xml/`).
- **TLS.** `res/xml/network_security_config.xml` allows plain `http://` and
  certificates you installed yourself, so a self-hosted server on a home or
  office network works. The login screen warns when the address starts with
  `http://`.
- **Server address.** `data/network/ServerUrl.kt` cleans up what you type,
  adds `https://` when you leave the scheme out, and refuses an address with a
  username or password in it.
- **Other apps.** `MainActivity` accepts the launcher and the share sheet but
  ignores any navigation data another app sends. Notification taps go through
  `NotificationRouteActivity`, which other apps cannot start, so they cannot
  push the app to a page. Broken share data is dropped instead of crashing
  the app.
- **Logging.** Request lines are written to the Android log (logcat) only in
  debug builds. The released APK **is** a debug build (see
  [The signing key](#the-signing-key)), so released installs log them too.

---

## Build locally

You need JDK 17 and the Android SDK (set `ANDROID_HOME`, or put `sdk.dir=` in
`android/local.properties`). The Gradle wrapper (9.1) is in the repo and
downloads itself.

```bash
# On your machine, from the repo root
cd android
./gradlew :app:testDebugUnitTest :app:assembleDebug
# APK: android/app/build/outputs/apk/debug/app-debug.apk
```

| Setting | Value | Where |
| --- | --- | --- |
| Application id | `cc.intelfeed.app` | `app/build.gradle.kts` |
| Package namespace | `com.example.intelfeed` | `app/build.gradle.kts` |
| minSdk / targetSdk / compileSdk | 24 / 36 / 36 | `app/build.gradle.kts` |
| Android Gradle plugin / Kotlin | 9.0.1 / 2.3.20 | `gradle/libs.versions.toml` |
| Version | `versionCode` + `versionName` | `version.properties` |

The JVM suite in `app/src/test/` covers API contracts and serialization
against a mock server, URL and date helpers, alert timing, navigation routes,
and the matrix and ransomware screens. The device suite in
`app/src/androidTest/` checks notification delivery, direct access to Workbench
tabs, and filter results. On Android 13 or newer, install the debug app and
grant it notification permission on the test device. From `android/`, run
`./gradlew :app:connectedDebugAndroidTest`.

---

## Versioning and releases

The version lives in one place, `android/version.properties`, and
`app/build.gradle.kts` reads it. `versionCode` must only go up: Android will
not install a lower one over a higher one.

The `android` CI job:

1. Runs when anything under `android/` or `.github/workflows/ci.yml` changes,
   on PRs and on pushes to `main`. It also runs on a manual run of the
   workflow. It is skipped on the Monday security sweep.
2. Loads the shared signing key from the `ANDROID_DEBUG_KEYSTORE` secret (see
   below), then runs the unit tests and builds the debug APK in one Gradle run
   on JDK 17.
3. Checks that the APK is signed with the shared key, and fails if not.
4. Attaches the APK to the run as an artifact.
5. On `main` only, if no `android-v<versionName>` release exists yet,
   publishes a GitHub release with that tag. The release has the APK, its
   SHA-256, and the merge commit's subject as the notes. A merge that does not
   change the version is built and tested but not released. The job summary
   says which happened.

To release a new version:

```bash
# On your machine, from the repo root
scripts/build_apk.sh            # bump the version (1.x -> 1.x+1), test, build,
                                # install on connected phones
scripts/build_apk.sh --major    # bump 1.x -> 2.0 instead
scripts/build_apk.sh --install  # only install the last build on connected phones
```

The APK stays at `android/app/build/outputs/apk/debug/app-debug.apk`. If no
phone is connected, the script tells you to plug one in with USB debugging on
and run it again with `--install`. If the build or tests fail, the script puts
the old version number back, so a number is never used up.

Then commit `android/version.properties`, open a PR titled
`android: <what changed>` (that title becomes the release notes), and merge.

### The signing key

Android only installs an update over an app signed with the same key. All
releases are signed with one shared debug keystore, so CI must use it too, or
the update fails with "App not installed". CI decodes the secret into its own
folder and points `ANDROID_USER_HOME` at it, which is the first place the
Android Gradle plugin looks for `debug.keystore`. After the build it compares
the certificate in the APK with the one in the keystore and fails the job if
they differ, so a release can never ship with a key the phones do not have.

Every release from 1.3 up is signed with the shared key.

To set the secret (repo admin, once):

```bash
# On your machine, with the keystore file in the current folder
base64 -i debug.keystore | gh secret set ANDROID_DEBUG_KEYSTORE -R a-oneil/IntelFeed
```

Then delete the local copy of the keystore. Without the secret the job still
builds and tests, but it publishes nothing and logs a warning. If a version
was merged before the secret was set, run the workflow again on `main`
(Actions → CI → Run workflow) and it will publish.

A local build (`scripts/build_apk.sh`) is signed with that machine's own
`~/.android/debug.keystore`. To install a local build over the released app,
or the other way round, put the shared keystore at that path. Back up the
existing file first: it is the debug key for every Android project built on
that machine.

The released APK is a **debug build** signed with a debug key, so the app is
debuggable, not minified, and logs request lines. Moving to a release build
needs a real signing key, a one-time reinstall for everyone, and
`assembleRelease` in CI.

---

## Where the code is edited

`android/` is edited in this repo like everything else: branch, commit, PR
against `main`. Documentation for the app is this file. The release history
is the Releases page.

### `.gitignore` notes

- The root `.gitignore` ignores `data/` folders at any depth (backend runtime
  data), which would also hide the app's `data` source package.
  `android/.gitignore` adds it back with `!data/`, so files under
  `app/src/main/java/com/example/intelfeed/data/` are tracked normally.
- Keystores (`*.keystore`, `*.jks`, `*.p12`) and built packages (`*.apk`,
  `*.aab`) are ignored both in `android/` and at the repo root, so a keystore
  dropped anywhere in the checkout cannot be committed by accident.
  `android/.gitignore` also ignores `local.properties`, build output, and
  Gradle and IDE files.

---

## Related docs

- [api-reference.md](api-reference.md) for the endpoints the app calls.
- [guide/reading-and-triage.md](guide/reading-and-triage.md) and
  [guide/priority-queue.md](guide/priority-queue.md) for the web screens the
  app follows.
- [contributing.md](contributing.md) for how CI is laid out.
