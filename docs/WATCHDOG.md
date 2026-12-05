# Watchdog

`plugins/Watchdog/` is a health watchdog for the bot itself. Once a minute
(`checkIntervalSecs`) it looks at every configured network and reports —
to the operator, once per problem — when something is wrong, and once
again when it recovers. **It never acts on any problem**: no kicks, no
bans, no mode changes, and it only ever speaks in `reportTarget` (or the
log when that is empty).

## What it checks

All logic lives in `plugins/Watchdog/checks.py` (`Snapshot` +
`evaluate()` + `Tracker`), pure Python with no supybot import so it can
be tested without IRC (`tests/test_watchdog_checks.py`). `plugin.py`
only builds a `Snapshot` from live `irc.state` and delivers the lines.

Problem kinds (stable key + one human line each):

| kind | meaning |
|---|---|
| `wrong_nick:<net>` | current nick differs from the configured nick (`networks.<net>.nick` or `supybot.nick`) |
| `disconnected:<net>` | the network connection is not up (a disconnected network reports *only* this) |
| `not_in_channel:<net>:<chan>` | a channel in `expectedChannels` for that network is not joined |
| `not_opped:<net>:<chan>` | a channel in `opChannels` is joined but the bot is not opped |
| `x_not_logged_in:<net>` | Undernet only: UndernetX is loaded and reports `identified` False |

## Reporting rules

- A problem must persist `graceSecs` (default 120) before it is reported,
  so a normal reconnect is silent.
- Each problem is reported once however long it lasts. When it clears,
  one `recovered:` line is sent — but only if it had actually been
  reported.
- At most `maxReportsPerHour` (default 20) lines per network per rolling
  hour. Extras are dropped for good and summarised in a single
  `N more suppressed` line once the window frees up.
- Networks are fully independent: state, grace, and the hourly cap are
  per-network.
- Lines are formatted `[watchdog] <network>: <text>` and
  `[watchdog] <network>: recovered: <text>`, sent only to
  `reportTarget` (`network/#channel`), and only if that network is
  connected and the channel is joined. Empty `reportTarget` (the
  default) means `log.info` only — nothing is ever sent to IRC.

## Settings

All global, all safe defaults (see `config.py`):

- `checkIntervalSecs` — 60
- `graceSecs` — 120
- `maxReportsPerHour` — 20
- `expectedChannels` — space-separated `network/#channel`, empty = no join checks
- `opChannels` — space-separated `network/#channel`, empty = no op checks
- `reportTarget` — `network/#channel`, empty = log only

## Commands / API

- `watchdogstatus` (admin): replies `all healthy` or one line per open
  problem with how long it has lasted.
- `status()`: public method returning `[(network, text, since_epoch)]`
  for open problems, for a web panel or similar.

## Hard limits

The code makes these impossible, not just unlikely: the only IRC writes
are `privmsg` to `reportTarget`; there are no network calls, no file
writes, and nothing secret is ever logged; the periodic timer is named
per-instance, cancelled in `die()`, and registered with `now=False`; a
failure checking one network is logged and never stops the others.
