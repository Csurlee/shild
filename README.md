# shild

An IRC channel guardian bot for Limnoria: an ML classifier + real host
reputation evidence (DNSBL, local IP lists, AbuseIPDB, Scamalytics) for
join/message analysis, a deterministic spam kick+ban plugin (SpamGuard), a
LAN web panel with history, undo and ban reviews, join-spike detection, a
health watchdog, weather, and GitHub push/issue/PR announcements.

Nothing is kicked or banned until the bot holds op and you turn the kill
switch off.
No classifier model ships -- train your own from your own shadow-mode data
once you have some (see docs/SHILD.md).

## Install

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Csurlee/shild/main/install.sh)"
```

See [`docs/INSTALL.md`](docs/INSTALL.md) for what this does, what it asks,
and the manual steps (registering the bot with IRC services, getting it
opped) it can't do for you.

## Plugin reference

- [`docs/SHILD.md`](docs/SHILD.md) -- the classifier + evidence gate + enforcement
- [`docs/SPAMGUARD.md`](docs/SPAMGUARD.md) -- deterministic content-match kick+ban
- [`docs/WEBPANEL.md`](docs/WEBPANEL.md) -- the LAN web panel
- [`docs/RAIDMODE.md`](docs/RAIDMODE.md) -- join-spike detection
- [`docs/WATCHDOG.md`](docs/WATCHDOG.md) -- the bot's own health checks
- [`docs/GITHUBWATCH.md`](docs/GITHUBWATCH.md) -- GitHub push/issue/PR announcements
- [`docs/WEATHER.md`](docs/WEATHER.md) -- current conditions, forecast, air quality
- [`docs/UNDERNETX.md`](docs/UNDERNETX.md) -- X login, manual X moderation commands

## Version

1.17 -- see [`CHANGELOG.md`](CHANGELOG.md).

## License

MIT for this project's own code -- see [LICENSE](LICENSE). A few files are vendored from other
projects under their own licenses; see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
