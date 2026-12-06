# Shild

AI + ML classifier analysis for IRC joins and channel messages, with op-gated real enforcement.

Every join (and, optionally, every channel message) in an enabled channel is analyzed and logged
to `data/shadow_decisions.jsonl` — this shadow-mode logging is **unconditional** in every enabled
channel, regardless of op status or the kill switch. On top of that, a `ban` verdict additionally
becomes a real kick + ban only when **both** hold: the global kill switch is off, and the bot can
actually act — either it holds real op in that channel right now (checked live, never cached), or
(2026-08-16, Undernet only) it lacks op but a live-verified X capability there lets it route the
action through Undernet's X service instead — see `docs/UNDERNETX.md`'s "X-routed enforcement
fallback". A `warn` verdict never triggers real action either way.

See the main [README](../README.md) for the decision pipeline (classifier → evidence gate →
optional Ollama → fusion → enforcement) and [`CLAUDE.md`](../CLAUDE.md) for full operational
history.

## Status / prerequisites

Shild does nothing in a channel until `plugins.Shild.enabled` is set `True` for that
`(channel, network)` pair — this is deliberate, opt-in, and not settable by a channel op
(`opSettable=False`).

For real enforcement (not just shadow logging) to ever fire, **all** of the following must hold:

1. `plugins.Shild.enabled` is `True` for that channel
2. the fused decision is `ban` (never `warn`)
3. the bot actually holds op in that channel right now (checked live via IRC state) **or**
   (Undernet only) a live-verified X capability fallback is available there — see
   `docs/UNDERNETX.md`'s "X-routed enforcement fallback"; this is a genuine fallback, never a
   substitute — a channel where the bot holds real op always uses the native path regardless of
   what the X cache says
4. `plugins.Shild.protection.killSwitch` is `False` (it **defaults to `True`** — safe out of the box)

Getting the bot opped at all is separate infrastructure (NickServ/ChanServ on Libera, X on
Undernet) — see `CLAUDE.md` → "Getting the bot opped". Even fully configured, Shild only ever
kicks+bans; it never voices, ops, or otherwise moderates beyond that.

## Commands

All seven commands are **owner-only** — they surface real people's nicks, hosts, and reputation
data, and `shildcheck` spends real third-party API budget per call.

### `shildconfig <#channel>`

```
<#channel>
```

**Private-message only** (2026-08-22, extended same day with UndernetX) — a live `MODE +b/kick
decision` can wait for `shildstatus`; this is for "what's actually configured to run in this
channel, right now." Reports the real protection posture for one channel in one place: Shild's own
per-channel toggles (`enabled`, `messageAnalysis`), SpamGuard's (`enabled`, `floodEnabled`,
`hilightEnabled`, `capsEnabled`, `mojibakeEnabled`, `raidEnabled`), and UndernetX's
(`enforcement.preferXCommands`), plus the global switches that still determine whether anything
actually happens there regardless of channel (`protection.killSwitch` for both plugins,
`Shild.ollama.enabled`, `SpamGuard.hostBanAutoRebanEnabled`, `UndernetX.enforcement.xFallbackEnabled`)
— one `Plugin.path: enabled/disabled` line each. Read via the plain registry tree, not a Python
import, so any of the other two plugins can be missing entirely and this still works — it just
replies `SpamGuard: not loaded` / `UndernetX: not loaded` for that section instead of erroring.
**"enabled" always means the registry value itself reads `True`** — for `protection.killSwitch`
specifically, that means the safety switch is *engaged* (no real enforcement can happen), the
opposite of "armed."

```
</query> shildconfig #windrop
<Shild> Shild.enabled: enabled
<Shild> Shild.messageAnalysis: disabled
<Shild> Shild.protection.killSwitch: disabled
<Shild> Shild.ollama.enabled: disabled
<Shild> SpamGuard.enabled: enabled
<Shild> SpamGuard.floodEnabled: disabled
<Shild> SpamGuard.hilightEnabled: disabled
<Shild> SpamGuard.capsEnabled: disabled
<Shild> SpamGuard.mojibakeEnabled: disabled
<Shild> SpamGuard.raidEnabled: disabled
<Shild> SpamGuard.protection.killSwitch: disabled
<Shild> SpamGuard.hostBanAutoRebanEnabled: disabled
<Shild> UndernetX.enforcement.preferXCommands: disabled
<Shild> UndernetX.enforcement.xFallbackEnabled: disabled
```

### `shildstatus`

```
takes no arguments
```

Reports Shild's status: classifier/model info, Ollama reachability, worker queue health, decision
counts since the last restart, and protection-mode state (kill switch, enforced count, pending
auto-unbans, ignore-list size). Sent as two separate IRC replies so nothing gets silently
truncated. The same data backs WebPanel's overview page, so IRC and the web panel can never drift.

```
<owner> shildstatus
<Shild> shild-py up 91234s (always shadow-logs; enforces only where opped and
        protection.killSwitch is off) | classifier: loaded (schema_hash=a1b2c3d4e5f6) |
        worker: running, dropped=0 | ollama: disabled (classifier-only) |
        events since restart: joins=142 messages=0 decisions=142 degraded=0 gated=3
<Shild> evidence cache: 87 entries | budget: {...} | protection: killSwitch=ON (safe)
        enforced=0 pending_unbans=0 ignored_hosts=4
```

### `shildreport [<YYYY-MM-DD>]`

```
[<YYYY-MM-DD>]
```

Returns an excerpt of the daily shadow-data review report (written by
`scripts/daily_data_analysis.sh`) — defaults to the most recent one, or a specific date. The full
report path is included in the reply so it can be opened directly.

```
<owner> shildreport
<Shild> 2026-08-13-report: 2 flagged: 91.193.232.107 (proxy+fraud, escalated); ...
<Shild> Full report: runtime/daily_analysis/2026-08-13-report.md
```

### `shildcheck <nick or host/IP>`

```
<nick or host/IP>
```

Manually runs the exact same classifier + evidence pipeline a live join would, against a nick
Shild has already seen (or is currently connected, via live IRC state), or a bare host/IP —
replies with the decision in the same format as a live `[shadow]` line, tagged
`[shadow-manual]`. **Never writes to `shadow_decisions.jsonl`** (not a real event) and **never
enforces**, regardless of the result or the kill switch — it only ever informs.

```
<owner> shildcheck 91.193.232.107
<Shild> [shadow-manual] checking 91.193.232.107 (91.193.232.107  @91.193.232.107 on undernet) ...
<Shild> [shadow-manual] BAN 91.193.232.107 (@91.193.232.107) in undernet via clas.+evi. (61%):
        IP 91.193.232.107 | network: Clouvider Limited AS62240 | flagged as proxy/VPN | ...
```

**Always shows a second line with the full gathered evidence (2026-08-14), regardless of the
outcome** — unlike the live `[shadow]` relay (which only ever posts non-`allow` decisions, so
staying terse is fine), this command always replies, including a clean `ALLOW` after a real Tier
1-3 lookup genuinely ran. The decision line's own reason text only ever embeds evidence when the
gate/escalation actually changed the action, so a clean check used to show nothing about what was
actually checked — fixed by always appending `[shadow-manual] evidence: ...` whenever evidence was
gathered (skipped only for the fast paths that never ran a real lookup at all: an ignored host, or
a channel-Tier-0-conclusive trusted cloak/account with nothing further to check).

**Shows prior aliases for the same host (2026-08-16)** — real ban-evasion detection (same person,
new nick after a kick/ban). `context.py`'s `ContextStore` now tracks, as a side effect of every
real join `snapshot()` already processes, every nick a given host has connected as; `shildcheck`
shows any others (never the nick currently being checked) as a separate
`[shadow-manual] <host> also seen as: ...` line, silent if there's no history. In-memory only, no
filesystem dependency (unlike the idea's origin — see below) — LRU-bounded per host so a very
long-lived/chatty host can't grow this unboundedly.

The underlying idea is adapted from progval's `NickTracker` plugin
(`github.com/progval/Supybot-plugins/tree/master/NickTracker`), which re-parses `ChannelLogger`'s
log files on demand — reimplemented independently rather than vendored, specifically because that
plugin is **AGPLv3**, a meaningfully heavier copyleft than anything else this project vendors
(BSD-3-Clause/MIT throughout — see `THIRD_PARTY_LICENSES.md`), and AGPL's network-use clause is a
genuinely different legal question for a bot that talks to IRC users over the network. Nothing
from that plugin's code was copied.

### `shildaudit <#channel>`

```
<#channel>
```

Re-runs the full classifier + evidence pipeline (idea adapted from Armour's `chanscan`, reimplemented
independently, nothing vendored — Armour has no license file at all) against **every user currently
present** in `<#channel>` — the people who joined before analysis existed, or before it was tuned,
and were therefore never evaluated. Same per-target path as `shildcheck` (both share
`_check_one_target`), with the same two guarantees: never writes to `shadow_decisions.jsonl`, and
never enforces, regardless of result or kill switch. **Deliberately does not require
`Shild.enabled`** for the target channel — auditing a channel analysis was never turned on for is
exactly the useful case.

**Spends real third-party API budget** (AbuseIPDB/Scamalytics/IPQS) — one lookup per user whose host
isn't already answered by a trusted cloak/services account, the ignore list, or a recent cached
decision (the decision cache is consulted here, unlike `shildcheck`, which deliberately never does —
a manual single check should genuinely re-check; a bulk sweep benefits from the cache as its single
largest budget saver). Replies with the exact number of lookups it's about to spend **before**
spending any of them, and **refuses outright** (never truncates) above `auditMaxUsers` (default 25)
— raise it deliberately via `@config` if you mean it. Only non-`allow` results are posted, one line
each; a clean sweep replies with a summary and nothing else.

```
<owner> shildaudit #windrop
<Shild> [shadow-audit] #windrop: 43 present (41 distinct hosts), 31 resolved locally
        (cloak/account/cached/ignored), 10 need network lookups -- proceeding
<Shild> [shadow-audit] WARN somehost (~x@203.0.113.7) in undernet/#windrop via clas.+evi. (58%): ...
<Shild> [shadow-audit] #windrop: done -- 1 flagged of 10 checked
```

**Real, worth knowing before running this on a busy channel**: the reputation worker's queue is
shared with the *live* join path and drops the *oldest* queued job when full — a large sweep could
silently discard real join evaluations queued behind it. `auditMaxUsers`'s default is deliberately
well under the worker's own queue capacity for this reason; run this during a quiet moment, not
mid-raid, and check the worker's dropped-count in `shildstatus` afterward if in doubt.

### `shildreview <ban id> <right|wrong> [note]`

Owner-only. Your verdict on a ban, by the `[ID: N]` in its kick message (also posted to the relay
channel when the ban happens). `wrong` lifts the ban if its unban is still pending (retrying if the
bot cannot right now) and adds the host to the ignore list; undo that with `shildunignore`. Both
verdicts are appended to `plugins.Shild.humanReviewsPath`; nothing retrains from them
automatically. Covers Shild bans only, not warnings or SpamGuard.

### `shildignore <nick or host/IP>`

```
<nick or host/IP>
```

Adds a host to Shild's ignore list — future joins/messages from it resolve straight to `allow`,
skipping the classifier/evidence/Ollama pipeline entirely. For a known friend, the operator's own
second bot, or anything else that shouldn't be judged. The argument is resolved to **a host**, the
same way `shildcheck` resolves its target — a bare nick is never stored, since anyone could take
that nick later and inherit the bypass.

```
<owner> shildignore mybot
<Shild> mybot!~mybot@1.1.1.1 added to the ignore list.
```

### `shildunignore <nick or host/IP>`

```
<nick or host/IP>
```

Removes a host from the ignore list. Tries an exact match against what's actually stored first
(the common case of copying a host straight out of `shildlistignore`'s output), then falls back to
resolving the argument as a nick in case it no longer resolves to the same host it was added
under.

### `shildlistignore`

```
takes no arguments
```

Lists every host on the ignore list.

### `verify <code>`

```
<code>
```

Redeems a warn-tier silence verification code (2026-09-04) — a real `warn` verdict, when
`protection.warnSilenceEnabled` is armed, quiets (`+q`, where the network's ircd supports it) or
bans without kicking (the fallback where it doesn't — see `silence.quietCapable`) the joining host,
and NOTICEs them a one-time code. `verify <code>`, sent as a **private message** (never usable
in-channel — it would just leak that a code exists to onlookers), lifts the restriction immediately
if the code matches AND the sender's current host matches the silenced one. No capability
requirement — anyone might legitimately have received a code. If nobody ever verifies, the
restriction still auto-lifts after `silence.durationSecs` (default 24h) regardless — see
"Warn-tier silence" below.

## Configuration

### Top level

| Value | Scope | Type | Default | Description |
|---|---|---|---|---|
| `plugins.Shild.enabled` | channel | Boolean | `False` | Whether shadow-mode analysis is active in this channel. Not op-settable. |
| `plugins.Shild.messageAnalysis` | channel | Boolean | `False` | Whether channel *messages* are analyzed, on top of joins (which are always analyzed once `enabled` is on). Off by default — message volume is what floods the Ollama worker queue. |
| `plugins.Shild.relayChannel` | network | String | `""` | Channel to relay "would have acted" shadow decisions to. Must never be the monitored channel itself. |
| `plugins.Shild.shadowDataPath` | global | String | `data/shadow_decisions.jsonl` | Path to the shadow-mode decision JSONL log. |
| `plugins.Shild.enforcementLogPath` | global | String | `data/enforcement_actions.jsonl` | Path to the JSONL log of real kick+ban actions Shild itself took. |
| `plugins.Shild.silenceLogPath` | global | String | `data/silence_actions.jsonl` | Path to the JSONL log of real warn-tier silence actions (quiet/no-kick ban) Shild itself took — see "Warn-tier silence" below. |
| `plugins.Shild.moderationLogPath` | global | String | `data/observed_moderation.jsonl` | Path to the observed-moderation log: kicks/bans taken by **others** in enabled channels. |
| `plugins.Shild.secretsPath` | global | String | `secrets.json` | Path to the gitignored API-key file (AbuseIPDB/IPQS/Scamalytics). `SHILD_*` env vars take precedence. |
| `plugins.Shild.budgetPath` | global | String | `budget.json` | Path to persisted daily/lifetime lookup-budget counters. |
| `plugins.Shild.banIdsPath` | global | String | `shild_ban_ids.json` | Path to the persisted counter assigning each real ban its permanent `[ID: N]`. |
| `plugins.Shild.ignoreList` | global | Space-separated list | `[]` | Hosts Shild never evaluates. Managed via `shildignore`/`shildunignore`, not meant to be hand-edited. |
| `plugins.Shild.auditMaxUsers` | global | Positive integer | `25` | Max users needing a real lookup that `shildaudit` will act on in one call — refuses outright above this rather than truncating. Deliberately well under the reputation worker's own queue capacity. |
| `plugins.Shild.decisionCache.enabled` | global | Boolean | `True` | Whether a host's most recent decision is reused for a repeat join/message. See "Decision cache" below. |
| `plugins.Shild.decisionCache.ttlSecs` | global | Positive float | `7200.0` (2h, raised from 30 min 2026-08-16) | How long a cached decision is reused before a repeat gets a genuinely fresh evaluation. |

> All `*Path` values are resolved relative to the bot's own working directory (`runtime/`) — never
> prefix them with `runtime/`.

### Decision cache

Added 2026-08-16 after a real live incident: a host reconnecting to a busy channel every 15-90
seconds (a flapping/reconnecting client, not a fresh attempt each time) was re-running the full
classifier+evidence pipeline — real AbuseIPDB/Scamalytics network calls, real budget consumption,
a real proxy-port scan — and re-posting an identical `[shadow] BAN ...` line every single time.

`decision_cache.py`'s `DecisionCache` remembers the most recent fused decision per **host**
(deliberately not per (nick, host) — every hard corroborating signal, AbuseIPDB/Scamalytics score,
an open proxy port, the geo/hosting flag, is a property of the IP, not the nick, so a nick change
from the same host correctly reuses the same well-founded decision rather than forcing a fresh,
rate-limited lookup for no new information about the host itself). A repeat join/message from the
same host within `decisionCache.ttlSecs` skips the shadow-log write and the `[shadow]` relay — a
cache hit is deliberately silent, since neither would carry anything new — but **still runs real
enforcement if it's newly eligible** (the bot could have been opped, or the kill switch flipped
off, since the original decision was cached): being cached is about not re-deciding, never about
suppressing real protection once it's armed. A cache hit does not refresh the entry's own age, so
a connection that flaps continuously still gets a genuinely fresh look once `ttlSecs` elapses,
rather than being able to keep itself cached forever just by reconnecting often.

**In-flight tracking, added the same day.** The cache above only protects a new event arriving
*after* a prior evaluation for the same host has fully completed — it does nothing for a burst of
near-simultaneous events, none of which have anything cached yet. Confirmed live: a host flooding
messages every ~2s produced 5 separate full evidence-gathering passes and 5 separate `[shadow]`
relay lines within seconds (evidence-gathering itself takes ~2s, and `worker.maxConcurrency=1`
serializes redundant lookups one after another rather than deduplicating them). `plugin.py` now
marks a host in-flight the moment it dispatches a worker evaluation and clears it once that
evaluation resolves; a second event for the same host arriving while it's in-flight is dropped
outright — no worker dispatch, no shadow-log write, no relay — since the in-flight evaluation's
own resolution already covers that host. In-flight markers also expire on their own after 60s
regardless of whether they're ever explicitly cleared, bounding the damage if a worker job is ever
silently dropped (queue full, worker not running) rather than leaving a host unmoderated until the
next restart.

Plugin-side only (no `shildml/` change) — `@reload Shild` picks it up.

### `ollama.*`

| Value | Type | Default | Description |
|---|---|---|---|
| `plugins.Shild.ollama.enabled` | Boolean | `True` (code default — **`False` in this deployment**) | Whether the live decision path consults Ollama at all. Off = classifier-only; a non-confident classifier read resolves cleanly to `allow` rather than "degraded". |
| `plugins.Shild.ollama.url` | String | `http://localhost:11434` | Ollama API base URL. |
| `plugins.Shild.ollama.model` | String | `llama3.2:1b` | Ollama model name. |
| `plugins.Shild.ollama.timeout` | Positive float | `45.0` | Request timeout (seconds). CPU-only inference measured 23–46s; too low and every decision degrades to fail-open. |

### `classifier.*`

| Value | Type | Default | Description |
|---|---|---|---|
| `plugins.Shild.classifier.modelPath` | String | `models/shild_v2.npz` | Path to the classifier artifact. Missing/corrupt file → classifier reads as unavailable, never crashes. |
| `plugins.Shild.classifier.reloadCheckSecs` | Positive integer | `300` | How often to check whether the artifact on disk changed and hot-reload it. |

### `thresholds.*`

| Value | Type | Default | Description |
|---|---|---|---|
| `plugins.Shild.thresholds.classifierAct` | Probability | `0.85` | Classifier confidence required to skip consulting Ollama. |
| `plugins.Shild.thresholds.ollamaAct` | Probability | `0.75` | Ollama confidence required to treat its answer as actionable. |
| `plugins.Shild.thresholds.classifierActWithEvidence` | Probability | `0.50` | Lower confidence bar used **only** when independent host evidence already agrees with the classifier's own top ban/warn pick. Never usable alone. |
| `plugins.Shild.thresholds.classifierBanSecondaryFloor` | Probability | `0.30` | Floor on the classifier's own ban-probability (not its top pick) for the secondary-rank escalation sub-rule: promotes a `warn` to `ban` when ban was the classifier's 2nd choice (ranked above allow) at/above this floor, plus hard corroborating evidence. See `evidence.enableSecondaryBanEscalation` below. |

### `evidence.*`

| Value | Type | Default | Description |
|---|---|---|---|
| `plugins.Shild.evidence.enabled` | Boolean | `True` | Whether to gather host evidence and apply the evidence gate at all. Off is only useful for A/B comparison via `scripts/gate_report.py`. |
| `plugins.Shild.evidence.abuseipdbThreshold` | Integer | `50` | AbuseIPDB abuse-confidence score (0–100) at/above which a host counts as corroborated bad. |
| `plugins.Shild.evidence.ipqsThreshold` | Integer | `85` | IPQualityScore fraud score (0–100) at/above which a host counts as corroborated bad. |
| `plugins.Shild.evidence.scamalyticsThreshold` | Integer | `75` | Scamalytics fraud score (0–100) at/above which a host counts as corroborated bad (independent of the blacklist flag, which always counts). |
| `plugins.Shild.evidence.requireHardEvidenceForBan` | Boolean | `True` | A `ban` must be corroborated by **hard** evidence (DNSBL/IRCBL hit, confirmed open proxy port, bogon, or a score over threshold); a bare `geo_proxy` flag alone caps the action at `warn`. Safety valve — not recommended to disable. |
| `plugins.Shild.evidence.scamalyticsExtreme` | Integer | `80` | Higher bar than `scamalyticsThreshold`, used only by the extreme-evidence escalation sub-rule — a score this high can promote `warn`→`ban` even when the classifier's own ban-probability ranked below allow. |
| `plugins.Shild.evidence.abuseipdbExtreme` | Integer | `90` | Same as `scamalyticsExtreme` but for AbuseIPDB. |
| `plugins.Shild.evidence.ipqsExtreme` | Integer | `95` | Same as `scamalyticsExtreme` but for IPQualityScore. |
| `plugins.Shild.evidence.enableSecondaryBanEscalation` | Boolean | `True` | Safety valve for both new secondary escalation sub-rules (secondary-rank floor and extreme-evidence override). Independent of `requireHardEvidenceForBan`, which only governs the older hard/soft cap. |

### `dnsbl.*` / `ipapi.*` / `abuseipdb.*` / `ipqs.*` / `scamalytics.*` / `proxyscan.*`

| Value | Type | Default | Description |
|---|---|---|---|
| `plugins.Shild.dnsbl.timeout` | Positive float | `2.0` | DNS lookup timeout (seconds) for DNSBL/DroneBL/bogon/Tor-exit checks (and IRCBL, when queried — see `ircblEnabled` below). Lowered from `5.0` on 2026-08-16 after live timing showed a slow zone can stall the whole Tier 1 stage for the full timeout. |
| `plugins.Shild.dnsbl.staggerMs` | Non-negative integer | `250` | Delay (ms) between *launching* each successive DNSBL zone query, instead of firing all 4 in one `asyncio.gather` burst. Added 2026-08-21: even after the timeout above bounded the worst case, a corpus scan found all 4 zones still failing together in 10.6% of events — a live test reproduced multiple zones landing at the exact same millisecond, pointing at local resolver-side queueing of a simultaneous burst (this box's `systemd-resolved` stub), not the remote zones being down. Staggering the launches spreads them across separate resolver transactions. Costs up to 3× this value in added worst-case Tier 1 latency (~750ms at the default) if every zone still times out. `0` restores the old fire-all-at-once behavior. |
| `plugins.Shild.dnsbl.cacheTtl` | Positive integer | `21600` (6h) | Cache TTL per IP for DNSBL results; also reused as the Tier 2 cache TTL. |
| `plugins.Shild.dnsbl.ircblEnabled` | Boolean | `False` | Whether `rbl.ircbl.org` is queried on the **live** join/message evidence path. Off by default (2026-08-16): live concurrent timing showed it's consistently the slowest of the 5 DNSBL zones and drags the other 4 down when fired together (`asyncio.gather`), and Undernet's own X service already g-lines off this same list, so a live ban here is often duplicate enforcement. Always still queried on a manual `!shildcheck`/`!shcheck`, regardless of this setting — an operator investigating a host gets every available signal with no live-enforcement risk. |
| `plugins.Shild.ipapi.timeout` | Positive float | `8.0` | HTTP timeout for ip-api.com geo/proxy lookups. |
| `plugins.Shild.ipapi.cacheTtl` | Positive integer | `86400` (24h) | Cache TTL per IP for ip-api.com results. |
| `plugins.Shild.ipapi.rateLimitPerMinute` | Positive integer | `45` | ip-api.com's free-tier rate limit. |
| `plugins.Shild.abuseipdb.enabled` | Boolean | `True` | Whether to call AbuseIPDB as a Tier 2 check. Silently skipped without a key. |
| `plugins.Shild.abuseipdb.dailyLimit` | Positive integer | `1000` | AbuseIPDB's free-tier daily limit. |
| `plugins.Shild.ipqs.enabled` | Boolean | `False` | Whether to call IPQualityScore. Ships off — the configured account has 0 usable free-tier credits. |
| `plugins.Shild.ipqs.lifetimeLimit` | Positive integer | `1000` | IPQualityScore's free-tier allowance (lifetime, not daily). |
| `plugins.Shild.scamalytics.enabled` | Boolean | `True` | Whether to call Scamalytics as a second Tier 2 check. Needs both a username and key; silently skipped otherwise. |
| `plugins.Shild.scamalytics.dailyLimit` | Positive integer | `161` | Daily approximation of Scamalytics' 5,000-credit/month free tier — 161/day is the tightest rate that still guarantees the monthly total never exceeds 5,000 even in a 31-day month. Raised 2026-08-15 from an earlier, more conservative 150/day after real usage hit that cap before end of day. |
| `plugins.Shild.scamalytics.dailyLimit2` | Positive integer | `161` | Same, for an optional second Scamalytics account used only once the primary's daily budget is exhausted. |
| `plugins.Shild.scamalytics.tieringEnabled` | Boolean | `True` | Whether the Scamalytics call is tiered on AbuseIPDB's own result (2026-08-16) rather than always firing alongside AbuseIPDB/IPQS. See "Scamalytics tiering" below. |
| `plugins.Shild.scamalytics.tierMinAbuseipdbScore` | Non-negative integer | `5` | An AbuseIPDB score below this is clean enough that Scamalytics is skipped. |
| `plugins.Shild.scamalytics.tierMaxAbuseipdbScore` | Non-negative integer | `50` | An AbuseIPDB score at/above this already hard-corroborates on its own, so Scamalytics is skipped. |
| `plugins.Shild.proxyscan.enabled` | Boolean | `True` | Whether to actively probe a joining host for open proxy ports (Tier 3). Connects to a third party's machine — qualitatively different from every other check. |
| `plugins.Shild.proxyscan.connectTimeout` | Positive float | `2.0` | Per-port connect timeout (seconds). |
| `plugins.Shild.proxyscan.overallTimeout` | Positive float | `6.0` | Hard deadline for the whole port scan regardless of port count. |
| `plugins.Shild.geoip.enabled` | Boolean | `True` | Whether to resolve a host's country from a local, offline MMDB file instead of relying solely on ip-api.com. See "Local GeoIP database" below. |
| `plugins.Shild.geoip.dbPath` | String | `geoip/dbip-city-lite.mmdb` | Path to the local MMDB file, resolved relative to `runtime/`. |
| `plugins.Shild.blocklist.enabled` | Boolean | `True` | Whether to check a host's IP against local FireHOL blocklists (a real hard evidence signal). See "Local IP blocklists" below. |
| `plugins.Shild.blocklist.dir` | String | `blocklists` | Directory containing the downloaded list files, resolved relative to `runtime/`. |
| `plugins.Shild.blocklist.lists` | Space-separated strings | `socks_proxy_30d sslproxies_30d cybercrime feodo_badips` | Which curated FireHOL lists to check, by name. |

### Scamalytics tiering

Added 2026-08-16, after both Scamalytics accounts (161/day each, 322/day combined) were observed
hitting their daily cap by mid-afternoon on a real traffic day, while AbuseIPDB (1000/day) still
had headroom — Scamalytics was being spent on every single Tier 2 event regardless of what
AbuseIPDB already found. AbuseIPDB and IPQS still run concurrently as before; Scamalytics now only
runs *after*, and only when AbuseIPDB's own score lands in the "genuinely ambiguous" middle band
(`tierMinAbuseipdbScore` to `tierMaxAbuseipdbScore`, default `5`–`50`, exclusive upper bound). A
score below the low bound is clean enough that a second opinion rarely changes anything; a score
at/above the high bound already gives AbuseIPDB's own hard-corroborating signal on its own, so a
second provider isn't needed to reach the same conclusion.

**Fails open, not closed**, whenever AbuseIPDB's score isn't available to tier on at all (disabled,
no key, budget-exhausted, or a genuine failure) — there's no data to make a skip decision from, so
Scamalytics is still called rather than silently losing coverage. Set `tieringEnabled` to `False`
to go back to always calling both, if this trade-off (fewer Scamalytics-confirmed escalations on
hosts AbuseIPDB already flagged on its own, in exchange for the daily budget actually lasting the
whole day) turns out to be the wrong one. A tiered-out skip is never recorded in `checks_failed` —
same convention as `scamalytics.enabled=False` or a missing key (not applicable this time, not a
failure) — since `evidence.py`'s own "confirmed clean" path depends on `checks_failed` staying
empty for a genuinely clean host.

### Local GeoIP database

Added 2026-08-15. `plugins/Shild/geoip.py` resolves a joining host's **country** from a local,
downloaded MMDB file (DB-IP City Lite, CC BY 4.0 — free, no API key, no rate limit) instead of
depending on ip-api.com's network round trip for it. This does **not** remove the ip-api.com call
itself — proxy/hosting/ASN/ISP detection has no free local equivalent, so that request still
happens every time a host needs a Tier 1 check. Only country's *source* changes: local first (no
network, no budget, still works if ip-api.com is slow/down/rate-limited for the day), falling back
to ip-api's own `countryCode` if the local database is missing or has no entry for that IP.

The database file isn't shipped (~130MB uncompressed) — download/refresh it with:

```bash
python scripts/update_geoip_db.py                 # download to runtime/geoip/dbip-city-lite.mmdb
python scripts/update_geoip_db.py --check          # report age, exit 1 if missing/stale (>~5 weeks)
```

DB-IP's own City Lite database updates monthly; there's no harm in refreshing more often, so a
weekly cron entry is reasonable (not installed automatically — add the line yourself, same as
every other scheduled job in this project):

```
0 5 * * 0 cd /path/to/shild-py && .venv/bin/python scripts/update_geoip_db.py >> runtime/geoip_update.log 2>&1
```

If the file is missing entirely, `geoip.enabled` fails open (not an error) and every lookup falls
straight back to ip-api.com's `countryCode`, exactly as before this feature existed.

### Local IP blocklists

Added 2026-08-15. Unlike the GeoIP database above, this **is** a real, new hard evidence signal —
membership on a locally-downloaded [FireHOL](https://github.com/firehol/blocklist-ipsets) community
IP blocklist is treated the same as a DNSBL hit (`hard_corroborates_bad()` in
`shildml/evidence.py`), not merely descriptive. Free, no API key, no rate limit, entirely offline.

Deliberately a small, curated set of specific, actively-maintained sources — **not** FireHOL's
giant multi-million-IP composite aggregates (e.g. `firehol_proxies` alone is ~3.1M IPs, too much
for this project's RAM-constrained deployment target and a much higher false-positive mix than the
individually-named trackers below):

| List | Source | What it tracks |
|---|---|---|
| `socks_proxy_30d` | socks-proxy.net | Open SOCKS proxies |
| `sslproxies_30d` | sslproxies.org | Open SSL/HTTPS proxies |
| `cybercrime` | cybercrime-tracker.net | Botnet command & control servers |
| `feodo_badips` | abuse.ch Feodo Tracker | Feodo banking-trojan C&C IPs |

Download/refresh:

```bash
python scripts/update_blocklists.py                # download to runtime/blocklists/
python scripts/update_blocklists.py --check         # report status, exit 1 if missing/stale
```

These lists update far more often upstream than the GeoIP database (some every few minutes), and a
refreshed file is picked up automatically on the very **next lookup** — no plugin reload or bot
restart needed (`blocklist.py` checks the file's mtime on each lookup, unlike the mmdb reader).
Still no harm running it hourly via cron (not installed automatically):

```
0 * * * * cd /path/to/shild-py && .venv/bin/python scripts/update_blocklists.py >> runtime/blocklists_update.log 2>&1
```

If no list files have been downloaded yet, `blocklist.enabled` fails open (not an error) — every
lookup just finds nothing, same as before this feature existed.

### `worker.*` / `report.*`

| Value | Type | Default | Description |
|---|---|---|---|
| `plugins.Shild.worker.maxQueue` | Positive integer | `8` | Max pending worker jobs before drop-oldest shedding. |
| `plugins.Shild.worker.maxConcurrency` | Positive integer | `1` | Max concurrent Ollama requests, matched to real backend capacity. |
| `plugins.Shild.report.dir` | String | `runtime/daily_analysis` | Directory of daily review reports. |
| `plugins.Shild.report.announce` | Boolean | `True` | Whether to relay an excerpt to `relayChannel` when a new report appears. |
| `plugins.Shild.report.checkIntervalSecs` | Positive integer | `600` | How often to check for a new report. |

### `protection.*`

| Value | Type | Default | Description |
|---|---|---|---|
| `plugins.Shild.protection.killSwitch` | Boolean | `True` (safe) | Global override: while `True`, Shild never takes a real enforcement action anywhere, regardless of op status. Shadow logging/relay is unaffected either way. |
| `plugins.Shild.protection.banDurationSecs` | Positive integer | `3600` (60 min) | How long a real ban lasts before automatic unban. |
| `plugins.Shild.protection.observeOnlyChannels` | Space-separated `network/#channel` | empty | Channels where Shild analyses, logs and relays but never bans or silences, whatever the kill switch says. SpamGuard has its own list. |
| `plugins.Shild.protection.warnSilenceEnabled` | Boolean | `False` (safe) | 2026-09-04: separate arm switch turning a `warn` verdict into a real but LESSER action (quiet, or a ban with no kick) — see "Warn-tier silence" below. Independent of `killSwitch` above. |

### Restarts and reboots

Temporary bans are saved to `plugins.Shild.pendingUnbansPath` (SpamGuard has its own
`plugins.SpamGuard.pendingUnbansPath`) until the unban has been sent, so a restart does not make
them permanent. An unban that is due while the bot is offline, not in the channel, not opped or not
logged in to X is retried every minute, and given up with a warning after seven days.

Without a systemd unit (which needs sudo), a user crontab line starts the bot after a reboot:

```
@reboot sleep 60 && $HOME/shild-py/scripts/botctl.sh start >> $HOME/shild-py/runtime/boot_start.log 2>&1
```

### Saved per-network settings

Plain Limnoria saves a per-network value (a back channel, `silence.quietCapable`, ...) only if
something read it since the bot started, so an unread one disappears after a restart. Shild
prevents this for every loaded plugin (`plugins/Shild/keepsettings.py`): before each save it
creates every value found in the config file. It cannot bring back a value that is already gone.

### Warn-tier silence (`silence.*`)

Added 2026-09-04, motivated by a real complaint: a registered/SpamGuard-exempt user (`aop`)
flooding a channel it was allowed to be in, where a `warn`-tier read had no real lever at all.
Armed via `protection.warnSilenceEnabled` (default `False`) AND real op in the channel — there is
no X-routed fallback for this yet (UndernetX's own X machinery only covers ban/kick, not arbitrary
modes). Never a kick, always reversible: a channel quiet (`+q`) on a network whose ircd supports
the quiet list mode, or a plain `+b` ban with **no kick** as the fallback where it doesn't (e.g.
Undernet's ircu) — the ban-only fallback does **not** immediately silence an already-present
talking user (a ban only blocks a future (re)join), a known, accepted asymmetry versus `+q`, not a
bug. A silenced user is NOTICEd a one-time code and told to `verify <code>` (see above) — no web
CAPTCHA (deliberately ruled out for this project already, see `CLAUDE.md`'s 2026-08-22
BlackTools/Armour section). If nobody ever verifies, the restriction auto-lifts on its own after
`silence.durationSecs`. Lifting needs op too: without it, `verify` says so and the periodic sweep
keeps the record and retries later.

| Value | Scope | Type | Default | Description |
|---|---|---|---|---|
| `plugins.Shild.silence.quietCapable` | network | Boolean | `False` | Whether this network's ircd supports the `+q` quiet list mode. `False` (the fail-safe default) falls back to a no-kick ban instead. Not yet live-verified on either of this project's own networks — confirm before relying on it. |
| `plugins.Shild.silence.durationSecs` | global | Positive integer | `86400` (24h) | How long a real silence lasts before automatic lift if never verified. |
| `plugins.Shild.silence.storePath` | global | String | `shild_silences.json` | Path to the persisted state for currently-active silences (host, mask, mode, verify code, expiry). |
| `plugins.Shild.silence.checkIntervalSecs` | global | Positive integer | `300` | How often the periodic sweep checks for expired silences to lift. |

## When changes take effect

| Live (re-read per event) | Needs `@reload Shild` | Needs a full restart |
|---|---|---|
| `thresholds.*` (incl. `classifierBanSecondaryFloor`) | `evidence.abuseipdbThreshold` / `ipqsThreshold` / `scamalyticsThreshold` / `requireHardEvidenceForBan` / `scamalyticsExtreme` / `abuseipdbExtreme` / `ipqsExtreme` / `enableSecondaryBanEscalation` | Never for config values — but the `shildml/fusion.py` + `shildml/evidence.py` code behind the two new `evidence.*Extreme`/`enableSecondaryBanEscalation`-gated escalation sub-rules (2026-08-14) needs a full restart to load at all, same as any other `shildml/` change |
| `protection.*` (incl. `warnSilenceEnabled`), `silence.quietCapable`, `silence.durationSecs` | `dnsbl.timeout`, `dnsbl.staggerMs`, `dnsbl.cacheTtl`, `ipapi.*`, `abuseipdb.*`, `ipqs.*`, `scamalytics.*`, `proxyscan.*`, `geoip.*`, `blocklist.*` | |
| `ollama.*` | `classifier.*`, `worker.*` | |
| `evidence.enabled`, `dnsbl.ircblEnabled` | all `*Path` values (incl. `silence.storePath`), `report.checkIntervalSecs`, `silence.checkIntervalSecs` | |
| `enabled`, `messageAnalysis`, `relayChannel`, `ignoreList`, `report.dir`, `report.announce`, `decisionCache.enabled` | `decisionCache.ttlSecs` | |

A code change to `shildml/` itself (the pure ML package) always needs a full bot restart — `@reload
Shild` does not re-import it, since it's a separate top-level package. See `CLAUDE.md` for the
history behind that rule.

## Files it reads/writes

| File | Purpose |
|---|---|
| `data/shadow_decisions.jsonl` | Every decision, unconditional (`fused_raw` + `fused` + `gate` + full `evidence`). |
| `data/enforcement_actions.jsonl` | Real kick+ban actions Shild itself took. Each record's `via` field (2026-08-16) is `"native"` (real op, MODE+KICK) or `"x"` (routed through UndernetX — see `docs/UNDERNETX.md`). |
| `data/silence_actions.jsonl` | Real warn-tier silence actions (quiet or no-kick ban, 2026-09-04) Shild itself took — see "Warn-tier silence" above. |
| `shild_silences.json` | Persisted state for currently-active warn-tier silences (host, mask, mode, verify code, expiry) — see "Warn-tier silence" above. |
| `data/observed_moderation.jsonl` | Kicks/bans observed from **other** ops/bots — free ground truth. |
| `secrets.json` | `abuseipdb_key`, `ipqs_key`, `scamalytics_username`/`_key` (+ optional `_username2`/`_key2`). |
| `budget.json` | Persisted daily/lifetime lookup-quota counters. |
| `shild_ban_ids.json` | Persisted counter for the `[ID: N]` shown in every real kick message. |
| `models/shild_v2.npz` | The trained classifier artifact. |

## Devin second opinion

With `plugins.Shild.devin.enabled True`, a join that the classifier is unsure
about is also sent to the Devin CLI when its host checks found something or the
ban rule is met. Devin gets nick, ident, host, channel, the classifier's scores
and every host check result (no message text -- this leaves your machine). The
answer appears as `[devin-advice]` in the relay channel and in
`data/devin_advice.jsonl`, with what was sent.

Ban rule: the classifier says ban, or DroneBL lists the host, or an AbuseIPDB,
IPQS or Scamalytics score is 50 or more. Trusted cloaks and services accounts
are never due.

Your marks on the devin tab (the right call: allow, warn or ban) become
examples: the newest six go with each new question as check results, classifier
verdict and your call, without nick, ident, host, IP, channel or network.

With `protection.listedHostBan` on (default off), a join that would be let in is
banned when DroneBL lists the host or a reputation score is 50 or more.

Devin bans only while `devin.banEnabled` is on (default off; "Devin banning" on
the panel), it answers ban, and the rule is met. The ban goes through the normal
Shild path, so the kill switch, observe-only list and op check still apply.

Devin runs with all tools denied (`shildml/devin.py`). Limits:
`devin.maxPerHour`, `devin.maxPerDay`. Requires `~/.local/bin/devin`, logged in.

## Telegram alerts

With `plugins.Shild.telegram.enabled True` (default off), a join the bot
let in but doubted — the classifier says warn or ban, or the address is
flagged as a proxy or hosting — is sent to your Telegram chat with **Allow**,
**Warn** and **Ban** buttons. Each records that verdict and does nothing to the user,
in `data/human_reviews.jsonl` in the same `allow_review` shape `shildmiss`
writes. A press never bans, silences or ignores anyone, and only presses
from the configured private chat count (a
group chat id does not work).

Decisions show as 🔴 BAN, 🟡 WARN or 🟢 ALLOW. After a press the buttons go
away and the alert shows your answer, so alerts that still have buttons are
the unanswered ones. Alerts sent before a restart expire.

Alerts and `/check` also show what the IP checks found, and for a warn or ban
verdict an estimate of which part (nick, ident, host or behaviour) pushed the
classifier there.

`/pause 2h` (or `/pause` until `/resume`) and `/quiet 23:00-07:00` (`/quiet off`) stop alerts
for a while or every night, by server time. Held alerts are kept, `/pending` shows them, and one note
says how many waited. The bot keeps deciding and logging as usual.

Unanswered alerts are kept for 7 days, across restarts; `/pending` sends the
newest five again.

Read-only commands in that chat: `/status` (channels and whether banning is
armed), `/last` (the newest join decisions) and `/check <nick>`. They change
nothing and send nothing on IRC. Trusted cloaks, services accounts and
ignored hosts never alert.

Setup: create a bot with @BotFather, add `"telegram_bot_token"` and
`"telegram_chat_id"` (message your bot once, then read the chat id from
`getUpdates`) to `runtime/secrets.json` — never the registry — then set
`telegram.enabled` and `@reload Shild`. Alerts carry nick, host, channel
and the bot's decision only — no message text — and are capped by
`telegram.maxPerHour` (default 20). All Telegram traffic runs on its own
thread; if Telegram is unreachable the bot carries on regardless.

## Keeping the local lists current

Neither script schedules itself. Crontab lines (blocklists daily, GeoIP monthly); both files are
picked up without a restart:

```
40 3 * * * cd $HOME/shild-py && .venv/bin/python scripts/update_blocklists.py >> runtime/list_updates.log 2>&1
50 3 2 * * cd $HOME/shild-py && .venv/bin/python scripts/update_geoip_db.py >> runtime/list_updates.log 2>&1
```
