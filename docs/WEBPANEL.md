# WebPanel

A LAN-only, authenticated web dashboard over data Shild/ChannelStats/ChannelLogger already
produce — a ZNC-web-style overview, channel logs, live channel preview, recently-scanned hosts,
per-channel stats, the evidence-gate A/B report, a commands reference, and (2026-08-24) a small,
explicitly allowlisted write surface.

**WebPanel exposes zero IRC commands.** It's controlled entirely through
`@config plugins.WebPanel.*` — `enable` takes effect live, no reload needed.

**Was read-only for a long time, on purpose — now has a small, scoped write surface.** Every
`POST` outside `/panel/controls/...`, `/panel/login` and `/panel/logout` is refused. The routes under
`/panel/controls/...` handle exactly four things: the Shild/SpamGuard kill switches (plus
UndernetX's X-fallback arm switch), the Shild and SpamGuard ignore lists, SpamGuard's term list, and 13 named
per-channel toggles — see "Controls (write surface)" below for the full design (CSRF, Origin/
Referer check, why there's still no code path that sets an arbitrary registry key). Ships
**inert**: `plugins.WebPanel.writeEnabled` defaults `False`.

## Setup

In order — skipping any step leaves the panel either unreachable or refusing every request:

1. **Enable it**: `@config plugins.WebPanel.enable True`
2. **Generate credentials** — run this directly on the server, never through IRC:
   ```
   python plugins/WebPanel/auth.py
   ```
   Run it **directly**, not as `python -m plugins.WebPanel.auth` — the `-m` form imports the file
   through the `plugins.WebPanel` package, which raises `AttributeError` via Limnoria's own
   i18n machinery. The script prompts for a username and password (never echoed, never logged) and
   prints two lines to paste into `runtime/secrets.json` yourself:
   ```json
   {"web_panel_user": "...", "web_panel_password_hash": "pbkdf2_sha256$600000$..."}
   ```
   **Both keys must be present or the panel returns 503 on every request** — unlike every other
   secrets loader in this repo (which fails open), a missing WebPanel credential fails **closed**,
   because "open" here means serving real nicks, hosts, and reputation scores to the LAN with no
   login at all.
3. **Bind the HTTP server** to a reachable address — Limnoria's own registry, not WebPanel's:
   ```
   @config supybot.servers.http.hosts4 192.168.1.10
   @config supybot.servers.http.port 8080
   ```
   `0.0.0.0` is Limnoria's own default — deliberately overridden to a specific LAN IP in this
   deployment, since there is **no TLS anywhere** in Limnoria's httpserver: the password and every
   page cross the network in cleartext. Never set `supybot.servers.http.publicUrl`, never
   port-forward this, never point dynamic DNS at it.
4. **Match `allowedHosts`** to that same address — the entire defense against DNS rebinding, and
   the most common way this looks "broken" when it isn't:
   ```
   @config plugins.WebPanel.allowedHosts "192.168.1.10:8080 127.0.0.1:8080 localhost:8080"
   ```
   Any request whose `Host` header isn't in this list gets a 400 **before** authentication is even
   checked. An empty list rejects everything.

## Logging in

`/panel/login` is a form for the same account as before (`web_panel_user` and its password); every
page has a **Log out** button that ends the session on the server.

- A session ends after `sessionIdleMinutes` (30) without a request, or `sessionMaxMinutes` (720)
  after login, whichever comes first. A live page left open refreshes itself, so it counts as use.
  A bot restart, `@reload WebPanel`, an `enable` toggle or a password change ends all sessions.
  At most 32 sessions exist at once; the least recently used one is dropped.
- The cookie (`shildpanel`) holds a random token and is `HttpOnly`, `SameSite=Strict`,
  `Path=/panel`. It is not `Secure`, because the panel is plain HTTP: someone who can read the LAN
  traffic can read the password and the cookie.
- Each login issues a new token. The server keeps only its hash.
- `maxAuthFailures` wrong attempts from one IP within 60s lock that IP out for `authLockoutSecs`.
  Logins, logouts and failed logins are written to the audit log (`login`, `logout`,
  `login_failed`) with the client IP, never the password. A failed attempt records the account name
  only when it was the real one, otherwise `?`. Attempts refused during a lockout are not recorded.
  None of these are announced in IRC.
- The login and logout forms carry a CSRF token and pass the same Host and Origin/Referer checks
  as every write. They work with `writeEnabled` off.
- The old HTTP Basic login (`Authorization` header) is gone; the header is ignored.

## Routes

All routes live under `/panel/`. Only `/panel/login` and `/panel/style.css` are served without a
session; any other request without one is redirected to the login page.

| Route | Shows |
|---|---|
| `/panel/` | Overview — the same data `!shildstatus` formats, so IRC and web can't drift. Also lists Shild's and SpamGuard's observe-only channels (read-only). |
| `/panel/health` | Plain-text `ok`. Still requires a session. |
| `/panel/logs` | Index of every logged `(network, channel)`, with a "Parted — deletes `<date>`" annotation for parted channels. |
| `/panel/log/<network>/<channel>` | Tail of that channel's log, IRC formatting stripped. `?n=` to request more lines (capped). |
| `/panel/report` | The newest daily shadow-data review report. `?date=YYYY-MM-DD` for a specific one. |
| `/panel/scans` | Table of recently scanned hosts from `data/shadow_decisions.jsonl`. `?n=` (1–100). |
| `/panel/history` | Action history, newest first — every real kick/ban/quiet the bot took (SpamGuard kbans, Shild kbans and warn-tier silences), plus non-action rows (killswitch/exempt/not-opped/etc.) only when `include=1` is ticked. Filter by `?network=`, `?channel=`, `?plugin=`, `?outcome=`, `?days=`. |
| `/panel/audit` | The panel's own write-action log, newest first — every change made through `/panel/controls/...` (who, from which IP, what, and the details as `key=value` pairs). Filter by `?action=`, `?actor=`, `?days=`. |
| `/panel/stats` | Per-channel ChannelStats counts, a 7×24 activity heatmap, and a background-refreshed near-miss/distribution summary. |
| `/panel/gate` | The pre/post-evidence-gate A/B report over the whole corpus (background-refreshed). |
| `/panel/history` (IDs) | The ID column is the Shild ban ID; rows with one come first, highest first, the rest newest first, and the ID box filters to one ban. With "include non-actions" ticked, each Shild allow can be marked Right, Should warn or Should ban; the mark goes to `human_reviews.jsonl` for training and changes no ban. |
| `/panel/devin` | The "Devin banning" arm/disarm button (also on controls), Devin's second opinions, newest 100, and whether Devin is online: the program is logged in and `api.devin.ai` is reachable, checked at most once a minute with `devin auth status` (no model call). Each answer can be marked with the right call, Allow, Warn or Ban (needs `writeEnabled`); marks go to `devin_reviews.jsonl` beside the log, change no ban, and the newest six are shown to Devin as examples. |
| `/panel/commands` | Every loaded plugin's commands with parsed docstring help — respects the same `public` gating the patched IRC `list` command enforces. |
| `/panel/live` | Index of channels available for live preview, with parted annotations. |
| `/panel/live/decisions` | Cross-network live decision feed (Shild's recent join/message events). |
| `/panel/live/<network>/<channel>` | Auto-refreshing tail of the last N lines. No JavaScript at all — plain `<meta http-equiv="refresh">`, `Content-Security-Policy: default-src 'none'`. |
| `/panel/controls` | Kill switches, the Shild and SpamGuard ignore lists, the per-channel picker. Read-only unless `writeEnabled` is on. |
| `/panel/controls/channel/<network>/<channel>` | 13 per-channel toggles (Shild `enabled`/`messageAnalysis`, SpamGuard's 10 `*Enabled` heuristics, UndernetX's `preferXCommands`). |
| `/panel/controls/terms` | SpamGuard's term list — add/remove by category (6 IRC-facing categories; removal is always by id, unambiguous across all 8 storage categories). |
| `/panel/settings` | Settings editor — a hardcoded allowlist of global registry values grouped by plugin (SpamGuard, Shild, UndernetX, RaidMode, Watchdog, WebPanel), each with current value, default, registry help text, and a reload note where relevant. Writes go to `POST /panel/controls/settings/set`. |

Every Shild-backed page degrades to a "not loaded" 200 rather than a 500 if Shild isn't loaded.

## Action history (`/panel/history`)

Read-only, newest first, behind the same login as every other page. It merges four existing
append-only JSONL logs — each tail-read with a bounded line/byte window, never loaded whole:

- `data/spamguard_actions.jsonl` (`SpamGuard.logPath`) — every matched event; `outcome=enforced`
  is a real kban, every other outcome is a non-action.
- `data/enforcement_actions.jsonl` (`Shild.enforcementLogPath`) — real Shild kick+ban records.
- `data/silence_actions.jsonl` (`Shild.silenceLogPath`) — real warn-tier quiet/ban records.
- `data/shadow_decisions.jsonl` (`Shild.shadowDataPath`) — decisions only, never proof of action;
  a `ban`/`warn` verdict here is a "would have acted" row. Shadow rows already covered by a real
  enforcement/silence record (same network+channel+host within 120s) are deduplicated so a real
  kban never appears twice.

Non-action rows (killswitch, observe-only, exempt, ignored-host, not-opped, or unmatched Shild
decisions) are hidden unless the "include non-actions" box is ticked, and render greyed. Filters:
`?network=`, `?channel=`, `?plugin=` (`Shild`/`SpamGuard`), `?outcome=`, `?days=` (all time when
omitted), and the display is capped at `plugins.WebPanel.historyMaxRows` (default 200) with the
true match count still reported. A missing, empty or half-written log just contributes no rows —
the page still renders, with a "No matching entries" note when nothing survives the filters.

Each real Shild kick+ban (an `enforcement_actions.jsonl` row — the only rows carrying a ban `id`)
gets **Right**/**Wrong** buttons when `writeEnabled` is on and Shild is loaded; SpamGuard rows and
Shild warn-tier silences never do. They are the web twin of the owner-only `shildreview <id>
<right|wrong>` IRC command — both go through the same `Shild._review_ban` code path, so a verdict
records the identical `human_reviews.jsonl` line (with the panel username as `reviewer`), and
"wrong" additionally lifts a still-pending unban and adds the host to Shild's ignore list. The
unban's `irc.state` access is handed to the bot's main thread (the web thread never touches IRC);
its outcome — sent, queued for retry, or nothing pending — is flashed back after the redirect.
A ban that already has a verdict shows "marked correct/wrong by \<reviewer\>" instead of buttons,
and a second submission is refused rather than silently double-logged. CSRF-protected (its own
`history-review` token scope) and audited as `history_review`.

## Audit log (`/panel/audit`)

Read-only, newest first, behind the same login as every other page. It tails the single
append-only JSONL log every successful write route records to —
`plugins.WebPanel.auditPath` (default `data/webpanel_actions.jsonl`), one object per line:
`ts`, `action`, `actor`, `client_ip`, `detail`. Each row shows the time, action name, actor,
client IP, and the detail dict rendered as readable `key=value` pairs (each value truncated to
120 characters). Filters: `?action=` (a dropdown of the actions seen in the scanned window),
`?actor=` (case-insensitive substring), and `?days=` (all time when omitted); the display is
capped at `plugins.WebPanel.auditMaxRows` (default 200) with the true match count still
reported. The log is tail-read with a bounded line/byte window, never loaded whole — a missing,
empty or half-written file just shows the "No audit entries" note. Everything on the page is
HTML-escaped like every other untrusted value.

## Controls (write surface, 2026-08-24)

**The write surface IS the allowlist** — `plugins/WebPanel/controls.py`'s `GLOBAL_SWITCHES` (3
entries) and `CHANNEL_TOGGLES` (13 entries) are the complete, hardcoded set of registry paths any
`POST` route can ever touch, plus SpamGuard's own term-add/remove validation and Shild's own
ignore-list validation. There is no route, anywhere, that accepts an arbitrary registry key and
writes it.

**Two CSRF layers**, neither alone the whole story:
- **Origin/Referer check (primary)** — a `POST` is rejected unless its `Origin` header (or, if
  absent, a same-origin `Referer`) matches an entry in `allowedHosts`. This is what actually stops
  a hostile page you merely visit from submitting a form here using your browser's login
  session — the `allowedHosts` Host-header check contributes nothing to this specific
  attack, since the attacker's form correctly targets the panel's own real address.
- **Signed CSRF token (secondary, defense-in-depth)** — a stateless HMAC token
  embedded in every rendered write form, checked on submit. Forging one would need XSS on the
  panel itself, which the existing `Content-Security-Policy: default-src 'none'` (no `script-src`
  at all) already rules out.
- **Neither layer defends against a LAN eavesdropper.** There is still no TLS anywhere in
  Limnoria's httpserver — the same caveat that already applies to the password and the session cookie.

**Kill-switch polarity is never conflated.** `Shild.protection.killSwitch`/
`SpamGuard.protection.killSwitch` mean `True` = *safe* (enforcement disabled); UndernetX's
`enforcement.xFallbackEnabled` means `True` = *armed*. `/panel/controls` renders these as two
separate sections with per-switch action labels naming the resulting state — never a generic
"toggle" button. Disarming a kill switch, or arming the X-fallback, requires an extra "yes, I
understand" confirmation checkbox in the same form; the safer direction doesn't.

**Every write is logged** to `data/webpanel_actions.jsonl` (who, what, when, from which client
IP) — and, since 2026-12-04, also announced once in IRC (see "Change announcements" below;
`plugins.WebPanel.announceChanges` turns that off).

**Ignore-list writes are host, IP or cloak only** (anything with a `.`, `:` or `/`, so `user/aop` works) — the web form doesn't accept a nick (resolving one needs
live `irc.state`, which the write routes must never touch — see the next section). Use
`!shildignore`/`!shildunignore` on IRC for nick-based resolution.

**Dashboard** (`/panel/`, the home page): **Needs attention** (a not-connected network, the bot on the wrong nick, a join spike in progress, channels where it is not opped, a stale status), a card per **network** (connected, nick, channels, how many opped), the **protection** switches and observe-only lists, the last 8 real **actions**, then the Shild details table that used to be the whole page. The live part comes from a snapshot the bot's main thread takes once a minute (the web thread never reads IRC state); if it is older than three minutes the page says so.

**Undo** (on `/panel/history`, only when `writeEnabled` is on): a real kick+ban by a native op (not an X-routed ban, not a quiet) gets an **Undo** button. It lifts the ban(s) in that channel whose host part matches the row (never a catch-all `*!*@*`, at most 5 per click) and removes the host from SpamGuard's ban history, so it is no longer announced as a known bad host. It does NOT add the host to any ignore list; do that separately on the controls page. The unban runs on the bot's main thread after the click (the web thread never touches IRC), needs the bot to hold op in that channel, and is fire-and-forget: the bot logs what it lifted. CSRF-protected and audited as `history_undo`.

**Known bad hosts** (`/panel/controls/hostbans`, linked from the controls page): the hosts SpamGuard has banned, shared by every network, with where each was first banned, why, hit count and whether it is still within the retention window. A **Remove** button deletes a false positive (CSRF-protected, audited as `hostban_removed`). A host listed here is announced in the relay channel when it joins a watched channel (SpamGuard's `hostBanWatchEnabled`).

**Term preview** (`/panel/controls/terms/preview`, linked from the terms page): type a term and a number of days and the page replays it over ChannelLogger's daily logs, showing how many people and events it would have hit, with samples, before you add it. It is read-only. Message lines in the logs carry only the nick and text, join lines carry nick, ident and host, and realnames are not logged, so realname terms cannot be previewed. The scan is capped by time and line count.

The add form has a target picker: Shild and SpamGuard (the default), Shild only, or SpamGuard only.
"Both" resolves both plugins first, so it never half-applies when one isn't loaded. Each list has its
own Remove buttons, and removing from one leaves the other alone. SpamGuard's list is
`plugins.SpamGuard.protection.ignoreHosts`; a match from an ignored host is logged as `ignored-host`.

## Settings editor (`/panel/settings`, 2026-12-04)

A second, separate allowlist — `plugins/WebPanel/settings.py`'s `SETTINGS` — covers **24 global
registry values** across SpamGuard, Shild, UndernetX, RaidMode, Watchdog and WebPanel itself
(observe-only channel lists, host-ban tuning, nick-regain, RaidMode's thresholds/modes/report
target, Watchdog's intervals/channel lists/report target, and `historyMaxRows`). Like the controls
allowlist, **the write surface IS the table**: the POST body carries an allowlist *key id*, never a
registry path, and there is no code path that accepts an arbitrary registry key. Credentials, tokens,
API keys, file paths and anything private are simply not in the table — they can't be written *or*
displayed.

Each row shows the setting's name, current value, registered default, its own registry help text,
and a note where a change only applies after `@reload <Plugin>` (or a restart). A plugin that isn't
loaded renders "not loaded" with no form. Every value shown is a global registry read — the same
no-node-creation-safe pattern as the kill switches, never the per-channel peek/warm machinery.

Writes go to `POST /panel/controls/settings/set` behind the same gate chain as every other write
route (`writeEnabled` → Host/session → Content-Type → Origin/Referer → CSRF token scoped `settings`).
Validation is strict and runs before anything changes: booleans accept only `true`/`false`,
integers must parse and be in range, channel lists are space-separated `network/#channel` entries
(max 50 entries, 100 chars each), mode strings must match `^\+[A-Za-z]{1,2}$`/`^-…$`, and report
targets are a single `network/#channel` or empty. An invalid value changes nothing and flashes an
error that does not echo the raw input back. Two directions are marked **risky** and need the
"I understand" confirmation checkbox, exactly like the dangerous kill-switch directions:
`spamguard_host_ban_auto_reban` → `true`, and `raidmode_observe_only` → `false`. The write itself
goes through the registry node's own `.set()` parser — the same one `@config` uses — so a stored
value is always one the plugin itself would accept. Every successful change is audit-logged as
`settings_set` with the key, old value and new value.

## Change announcements (IRC, 2026-12-04)

Every successful write is also announced **once** in IRC as a single `[panel] <who> <what>`
line — who changed it, what changed, and the old → new value where there is one
(`[panel] alice turned SpamGuard kill switch ON`, `[panel] alice set RaidMode join threshold:
8 -> 12`, `[panel] alice added ignore host 203.0.113.5 (Shild and SpamGuard)`). All the logic
lives in `plugins/WebPanel/announce.py` (pure, no supybot import); `http.py`'s single
`_record_audit` helper triggers it for every write route, so a future route can't forget, and
`plugin.py` delivers it on the main thread via `schedule.addEvent` — the web thread never
touches IRC state, exactly like the history-undo unban.

**Where it goes.** A network's report channel is Shild's `relayChannel` for that network, else
SpamGuard's. A change concerning one network (a per-channel toggle, a history undo, or a
setting whose channel-list/`network/#channel` target diff touches only that network) is said
only in that network's report channel; a global change (kill switches, ignore lists, terms,
host-ban removal, scalar settings, unidentifiable diffs) is said in **every** connected
network's report channel. No report channel configured, network not connected, or the bot not
in that channel: nothing is sent there — the others still get it.

**Hard limits.** The client IP is never included (it's an audit-log field, not announcement
data); a SpamGuard term is named by category and id only — its text is stripped before the main
thread ever sees it, so spam content can't be repeated into a channel; every value has control
characters/newlines stripped and the line is capped at 350 chars; at most 10 announcements per
minute, with the rest collapsed into a single `[panel] N more panel changes` line; and a
failure to announce never breaks or delays the change itself (the write has already happened —
both sides swallow their own errors). A refused or failed write announces nothing,
and neither does saving a setting with the value it already has (the audit log still records it). Disable the
whole feature with `plugins.WebPanel.announceChanges False`.

## Daily summary (IRC, 2026-12-04)

Once a day, each connected network's report channel gets a `[daily] ...` summary of the last
24 hours **for that network only** — joins/messages evaluated, warnings (Shild's warn-tier
silences), bans (Shild kick+bans, X-routed included, and SpamGuard enforced kbans), and a
second `note` line only when something went wrong: degraded decisions, SpamGuard matches that
wanted to act but found the bot not opped, or a log file that exists but couldn't be read.
A network with literally nothing to report still gets its one-line "quiet" message.

The counting logic is pure (`plugins/WebPanel/dailysummary.py`, no supybot import) and routes
each JSONL record on its own `source` field — the same four logs `/panel/history` reads:
`shadow_decisions.jsonl` (evaluated counts + degraded), `spamguard_actions.jsonl` (enforced /
not-opped), `enforcement_actions.jsonl` (Shild bans) and `silence_actions.jsonl` (warnings).
It is **counts only** — no nick, host, term text or reason ever reaches the message.

Delivery reuses the announcement rules exactly: Shild's `relayChannel` for that network, else
SpamGuard's; nothing sent where no report channel resolves or the bot isn't in it. Scheduling
is a 60-second main-thread tick (`_daily_summary_tick`) that only decides *whether* it's time —
the actual file reads run on a daemon worker thread and hand the finished lines back via
`schedule.addEvent`, because `shadow_decisions.jsonl` alone is over 100 MB and must never be
scanned on the IRC thread. `plugins.WebPanel.dailySummaryHour` (default **8**, server-local)
is the send hour; a bot that was down catches up at the first tick at or after it.
At-most-once-per-day is persisted per network in `webpanel_daily_summary.json`
(`dailySummaryStatePath`), so a restart or `@reload WebPanel` can't double-post. Runs whenever
the plugin is loaded — independent of `enable`, since it's an IRC feature, not a web one;
`plugins.WebPanel.dailySummaryEnabled False` turns it off.

## Why per-channel writes go through a "peek/warm" split instead of the normal registry API

Limnoria's HTTP server runs on its **own dedicated thread**, separate from the main IRC reactor
thread — so a per-channel registry read/write from a write route runs concurrently with everything
else the bot is doing. `registry.Value.getSpecific()` (the normal way to read a per-channel value)
and the bundled `Config` plugin's own `channel` command (the normal way to write one) both *create*
a registry node as a side effect of merely being called — safe on the single main IRC thread it was
always called from, not safe from a second thread, since Limnoria's own config-flush code
(`list.sort()`/dict iteration over the registry tree, run on shutdown) can race a concurrent node
creation and silently drop the write-back.

Fixed with three pure helpers in `controls.py`: `peek_channel_value` reads a value WITHOUT ever
creating a node (correct by construction — a node that doesn't exist yet always holds exactly its
parent's inherited value); `warm_channel_nodes` is the only function allowed to create a node, and
it's called only from a periodic **main-thread** event (`controlsWarmIntervalSecs`, default 60s,
`now=True`); `write_channel_value` refuses to write anything until both target nodes already exist
— which is what makes it structurally impossible for the HTTP thread to ever create one itself. A
channel's toggles are unwritable for at most one warm interval after the bot joins it (or after a
`@reload WebPanel`/`enable` toggle) — the page shows "not warmed up yet" instead of silently
failing.

## Configuration

All values are **global** except the 13 per-channel toggles listed above (which belong to
Shild/SpamGuard/UndernetX, not WebPanel itself).

### Access control

| Value | Type | Default | Description |
|---|---|---|---|
| `plugins.WebPanel.enable` | Boolean | `False` | Whether the panel's HTTP routes are hooked at all. Takes effect live. |
| `plugins.WebPanel.secretsPath` | String | `secrets.json` | Path to the file holding `web_panel_user`/`web_panel_password_hash`. |
| `plugins.WebPanel.allowedHosts` | Space-separated list | `127.0.0.1:8080 localhost:8080` | Host-header allowlist — the entire DNS-rebinding defense. Must match the actual bind address/port. |
| `plugins.WebPanel.sessionIdleMinutes` | Positive integer | `30` | A login session ends after this long without a request. |
| `plugins.WebPanel.sessionMaxMinutes` | Positive integer | `720` | The longest a login session lasts, however busy. |
| `plugins.WebPanel.maxAuthFailures` | Positive integer | `5` | Failed logins from one client IP within 60s before lockout. |
| `plugins.WebPanel.authLockoutSecs` | Positive integer | `300` | Lockout duration once `maxAuthFailures` is hit. |

### Data sources

| Value | Type | Default | Description |
|---|---|---|---|
| `plugins.WebPanel.channelLogDir` | String | `""` | Base directory of ChannelLogger's per-channel logs. Empty derives it from Limnoria's own log directory. |
| `plugins.WebPanel.reportDir` | String | `""` | Directory of Shild's daily report files. Empty derives it from `Shild.report.dir` if loaded. |
| `plugins.WebPanel.shadowDataPath` | String | `""` | Path to `data/shadow_decisions.jsonl`. Empty derives it from `Shild.shadowDataPath` if loaded. |
| `plugins.WebPanel.humanReviewsPath` | String | `""` | Path to Shild's `human_reviews.jsonl` verdict log. Empty derives it from `Shild.humanReviewsPath` if loaded — `/panel/history` reads it to show each ban's existing Right/Wrong verdict. |
| `plugins.WebPanel.partedStatePath` | String | `webpanel_parted.json` | Persisted record of when each parted channel was first observed parted. |

### Page behavior

| Value | Type | Default | Description |
|---|---|---|---|
| `plugins.WebPanel.logTailLines` | Positive integer | `300` | Default lines shown on `/panel/log/...`. |
| `plugins.WebPanel.logTailMaxBytes` | Positive integer | `1048576` (1 MiB) | Hard cap on bytes ever read for one log-tail request. |
| `plugins.WebPanel.recentScansCount` | Positive integer | `10` | Default rows on `/panel/scans` (max 100 via `?n=`). |
| `plugins.WebPanel.historyMaxRows` | Positive integer | `200` | Max rows `/panel/history` renders after filtering. |
| `plugins.WebPanel.auditMaxRows` | Positive integer | `200` | Max rows `/panel/audit` renders after filtering. |
| `plugins.WebPanel.summaryRefreshSecs` | Positive integer | `300` | How often `/panel/stats`' background summary recomputes. |
| `plugins.WebPanel.gateRefreshSecs` | Positive integer | `900` | How often `/panel/gate`'s A/B report recomputes. |
| `plugins.WebPanel.livePreviewSource` | String (`logfile`/`none`) | `logfile` | Where per-channel live preview gets its content, or disables it. |
| `plugins.WebPanel.liveLines` | Positive integer | `40` | Lines shown per refresh on a live-preview page. |
| `plugins.WebPanel.liveRefreshSecs` | Positive integer | `10` | Auto-refresh interval (floored at 3 regardless of this value). |
| `plugins.WebPanel.liveDecisionsCount` | Positive integer | `30` | Rows shown on `/panel/live/decisions`. |
| `plugins.WebPanel.partedRetentionDays` | Positive integer | `7` | Days after a channel is first observed parted before its log directory is **deleted** — irreversibly. |
| `plugins.WebPanel.partedCheckIntervalSecs` | Positive integer | `3600` | How often the parted-channel check runs. |

### Controls (write surface)

| Value | Type | Default | Description |
|---|---|---|---|
| `plugins.WebPanel.writeEnabled` | Boolean | `False` | Master arm switch for every `POST` route under `/panel/controls/`. Checked FIRST, before even the Host/session gate. Login and logout are not affected. |
| `plugins.WebPanel.csrfTokenTtlSecs` | Positive integer | `1800` | Rounding bucket for the CSRF token embedded in write forms — valid for between this and 2x this after being rendered. |
| `plugins.WebPanel.controlsWarmIntervalSecs` | Positive integer | `60` | How often the main-thread "warm" pass runs — see the peek/warm section above. |
| `plugins.WebPanel.auditPath` | String | `data/webpanel_actions.jsonl` | Where every successful write action is logged. |
| `plugins.WebPanel.announceChanges` | Boolean | `True` | Whether every successful write is also announced once in IRC (see "Change announcements"). Read live per write. |
| `plugins.WebPanel.dailySummaryEnabled` | Boolean | `True` | Whether the once-a-day per-network `[daily] ...` IRC summary is sent (see "Daily summary"). Independent of `enable`. Read live every tick. |
| `plugins.WebPanel.dailySummaryHour` | Integer 0–23 | `8` | Hour of day (server-local) the daily summary is sent. Read live every tick. |
| `plugins.WebPanel.dailySummaryStatePath` | String | `webpanel_daily_summary.json` | Per-network "last summary sent" dates — the at-most-once-per-day record across restarts/reloads. |

## When changes take effect

`enable` is live (hooks/unhooks the HTTP routes immediately), as is `allowedHosts` and
`writeEnabled` (both re-read per request) and `dailySummaryEnabled`/`dailySummaryHour` (re-read
every 60-second tick; `dailySummaryStatePath` is read at load and on each save). Everything else — the session and lockout values, refresh
intervals, path overrides, and the CSRF/warm-interval/audit-path values above — is captured at
plugin load/reload time and needs `@reload WebPanel`. Credential file changes (a new hash in
`secrets.json`) are picked up on the next request via mtime watching, without a reload, and end
every session made with the old password. A
`@reload WebPanel` also regenerates the CSRF signing key, invalidating any currently-open write
form (a deliberate tradeoff, not a bug).

## Files it reads/writes

| File | Purpose |
|---|---|
| `secrets.json` | `web_panel_user`, `web_panel_password_hash` (PBKDF2-SHA256, 600k iterations). |
| `webpanel_parted.json` | When each parted channel was first observed parted. |
| `webpanel_daily_summary.json` | Per-network date the daily IRC summary was last sent (at-most-once-per-day across restarts). |
| `runtime/logs/ChannelLogger/` | Read-only — the log files the panel serves and, eventually, deletes on retention expiry. |
| `data/webpanel_actions.jsonl` | Append-only audit log of every successful write action, login, logout and failed login. |

**Evidence gate page** (`/panel/gate`): the pre/post-gate A/B counts in plain words (cards, reasons, before and after, evidence involved) instead of raw JSON, plus the latest decisions the gate changed, read from a bounded tail of the shadow log. Each changed row has an **Ignore host** button that posts to the controls page's existing ignore route (Shild list only; CSRF and audit as there). Logic in `plugins/WebPanel/gateview.py`.

**Readable stats and report pages (2026-12-04):** `/panel/stats` and `/panel/report` show cards, bars and tables instead of raw JSON; the report page renders the daily markdown and links the last 14 days. Setting descriptions on `/panel/settings` sit behind an (i) marker (CSS hover and focus, no script).
