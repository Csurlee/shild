# Changelog

## 1.20

- Telegram: `/pause [30m|2h|1d]`, `/resume` and daily quiet hours with `/quiet 23:00-07:00`. Held alerts are kept for `/pending`.

## 1.19

- Telegram: alerts now have Allow, Warn and Ban buttons (older alerts keep working). Each only saves your mark.

## 1.18

- Telegram: unanswered alerts are kept for 7 days across restarts, and `/pending` sends them again.
- Installer: when probation is on and SpamGuard watches no channel, the wizard now asks for the channels.

## 1.17

- New: Telegram alerts for doubtful joins with Right/Wrong buttons, coloured decisions, reasons, and read-only /status, /last and /check (off by default).
- New: watch-only probation for doubtful newcomers (off by default).
- New: optional "listed host" ban rule (`protection.listedHostBan`, off by default).
- New: `shildmiss` command to record a join the bot should have banned.
- Web panel and install guide updates.
- The one-line installer now asks about the listed-host rule, Telegram alerts and probation.

## 1.16

- Web panel: Devin tab (online status, answers, your marks), overview shows the last 5 answers, active tab highlighted, menu wraps instead of scrolling.
- Web panel history: ban ID column and filter, filters kept after Right/Wrong/Undo, Shild allow decisions can be marked right, should warn or should ban.
- Devin second opinion: receives all classifier and host-check data and your marked examples. New `devin.banEnabled` switch (off by default) lets a Devin answer ban when the ban rule is met.
- Install: the example secrets file now ships in `contrib/`; the daily scripts find their own folder.
- Docs: `docs/INSTALL.md` is now a full step-by-step install guide.

## 1.15

- Web panel: login page, dashboard, settings editor, audit log, action history with undo, known bad
  hosts, evidence-gate page, change announcements and a daily IRC summary.
- Ban reviews: `shildreview <id> <right|wrong>`, Right/Wrong buttons in the panel, a ban accuracy
  scoreboard, and `scripts/reviews_to_training.py` to turn reviews into training rows.
- New plugins: RaidMode (join-spike detection) and Watchdog (the bot reports its own problems).
- SpamGuard: ignore list, observe-only channels, term preview, watch mode for hosts banned anywhere.
- Shild: observe-only channels; pending unbans survive restarts; optional Devin second opinion
  (advice only, off by default, sends join data to a cloud service).
- Nick regain on every network; clearer ban messages.

## 1.14

- Warn-tier silence (`protection.warnSilenceEnabled`, off by default): a `warn` verdict can quiet a
  user, or ban without kicking, with a `verify <code>` way out and automatic expiry. A silence is
  only lifted while the bot holds op.
- SpamGuard: repeated "not acted on" relay lines are throttled (`relayRepeatSuppressSecs`).

## 1.13

Initial public release.

## 1.12

Initial public release.

## 1.11

Initial public release.

## 1.10

Initial public release.

## 1.9

Initial public release.

## 1.8

Initial public release.

## 1.7

- Local offline GeoIP lookups (`geoip.enabled`, `scripts/update_geoip_db.py`): resolves a host's
  country from a downloaded MMDB instead of depending on ip-api.com's network round trip for it.
- Local FireHOL IP blocklists (`blocklist.enabled`, `scripts/update_blocklists.py`): a new hard
  evidence signal from curated, free, offline open-proxy/botnet-C&C IP lists.
- Scamalytics daily budget raised to the tightest rate that still respects the true 5,000/month
  free-tier cap.

## 1.6

Initial public release.

## 1.5

Initial public release.

## 1.4

Initial public release.

## 1.3

Initial public release.

## 1.2

Initial public release.

## 1.1

Initial public release.

# Changelog

## 1.0

Initial public release.

