"""WebPanel: a LAN-only, authenticated web dashboard for shild-py --
ZNC-style overview/stats/logs/live-preview/commands pages over data
Shild/ChannelStats/ChannelLogger already produce, plus (2026-08-24) a
small, explicitly allowlisted write surface.

Separate plugin from Shild on purpose, same reasoning as GitHubWatch's
own module docstring: this is a presentation layer over data that
already exists, not threat-analysis logic, and keeping it independent
means it can be loaded/reloaded/disabled without touching Shild's state
or its hermetic test suite at all.

**Was read-only for a long time, on purpose -- now has a small, scoped
write surface (2026-08-24).** `WebPanelCallback.doPost` (http.py)
handles exactly the routes under `/panel/controls/...` (kill switches,
per-channel toggles, SpamGuard terms, Shild's ignore list -- see
controls.py's own module docstring for the exhaustive allowlist); every
other path except login and logout gets a bare 405. Every page needs a
login session (sessions.py). This needed, and now has, real CSRF
protection (csrf.py), an Origin/Referer check, a capability-based
allowlist of exactly which registry keys are settable (controls.py --
there is still no code path that writes an arbitrary registry key), and
an audit log (audit.py) -- see this project's WebPanel design notes
(CLAUDE.md) for the full reasoning, including the registry-node-creation
race the peek/warm split below exists to avoid. Ships inert
(`plugins.WebPanel.writeEnabled` defaults False) until deliberately
armed.

**Fail-closed on missing credentials**, unlike every other secrets
loader in this repo -- see secrets.py's module docstring for why the
polarity is inverted here (a missing key elsewhere just disables an
optional feature; a missing key here would mean serving real users'
channel logs and shadow-decision data to the LAN with no login at all).
"""
from __future__ import annotations

import itertools
import json
import threading
import time
from pathlib import Path

from supybot import callbacks, conf, httpserver, ircmsgs, log, schedule, world

from . import announce, dashboard, dailysummary, undo
from .http import WebPanelCallback

# Unique names for the fire-and-forget unban events (schedule.py's duplicate-name
# assert sits outside its lock, so never reuse one).
_undo_counter = itertools.count()
# Same reasoning for the fire-and-forget announcement events.
_announce_counter = itertools.count()
# And for the fire-and-forget daily-summary compute events.
_daily_summary_counter = itertools.count()

# How often the main-thread daily-summary tick checks whether it is time
# to send. 60s keeps the actual send within a minute of the configured
# hour while the tick itself is a few dict lookups -- the expensive part
# (reading the JSONL logs) only ever runs on the worker thread.
_DAILY_SUMMARY_TICK_SECS = 60


def _run_unban(network: str, channel: str, host: str) -> None:
    """Runs on Limnoria's main IRC thread via schedule. Re-resolves the live
    network at fire time (a reconnect or reload between the click and now is a
    harmless no-op) and lifts only bans whose host part matches `host`."""
    irc = world.getIrc(network)
    if irc is None or not getattr(irc, "afterConnect", False):
        log.warning("WebPanel undo: %s is not connected, nothing unbanned", network)
        return
    state = irc.state.channels.get(channel)
    if state is None:
        log.warning("WebPanel undo: not in %s/%s", network, channel)
        return
    if irc.nick not in state.ops:
        log.warning("WebPanel undo: not opped in %s/%s, cannot lift the ban", network, channel)
        return
    masks = undo.select_ban_masks(state.bans, host)
    if not masks:
        log.info("WebPanel undo: no ban matching %s in %s/%s", host, network, channel)
        return
    for mask in masks:
        irc.sendMsg(ircmsgs.mode(channel, ("-b", mask)))
    log.info("WebPanel undo: lifted %d ban(s) for %s in %s/%s", len(masks), host, network, channel)

_DEFAULT_REPORT_DIR = "daily_analysis"
_DEFAULT_SHADOW_DATA_PATH = "data/shadow_decisions.jsonl"
_DEFAULT_SPAMGUARD_LOG_PATH = "data/spamguard_actions.jsonl"
_DEFAULT_SHILD_ENFORCEMENT_LOG_PATH = "data/enforcement_actions.jsonl"
_DEFAULT_SHILD_SILENCE_LOG_PATH = "data/silence_actions.jsonl"
_DEFAULT_HUMAN_REVIEWS_PATH = "data/human_reviews.jsonl"


class WebPanel(callbacks.Plugin):
    def __init__(self, irc):
        self.__parent = super(WebPanel, self)
        self.__parent.__init__(irc)
        self._http_running = False
        self._callback = None
        # Scheduler events are global and survive plugin reload, so use
        # a name unique to this instance and always clear it first --
        # same convention as Shild's own periodic events.
        self._parted_check_event_name = f"webpanelPartedCheck-{id(self)}"
        self._controls_warm_event_name = f"webpanelControlsWarm-{id(self)}"
        # IRC announcements of panel writes (announce.py) -- the limiter
        # is main-thread state, touched only from _run_announce and the
        # end-of-window flush, both scheduled onto this thread.
        self._announce_limiter = announce.RateLimiter()
        self._announce_flush_event_name = f"webpanelAnnounceFlush-{id(self)}"
        self._announce_flush_armed = False
        # Daily per-network summary (dailysummary.py, 2026-12-04). The
        # tick runs on the main thread every _DAILY_SUMMARY_TICK_SECS;
        # the file reads run on a daemon worker thread and hand the
        # finished lines back via schedule.addEvent -- the >100 MB
        # shadow_decisions.jsonl must never be scanned on this thread.
        # `_daily_summary_sent` is {network: "YYYY-MM-DD"} persisted to
        # dailySummaryStatePath so a restart/reload can't double-send.
        self._daily_summary_event_name = f"webpanelDailySummary-{id(self)}"
        self._daily_summary_sent = self._load_daily_summary_state()
        self._daily_summary_running = False
        try:
            schedule.removeEvent(self._daily_summary_event_name)
        except KeyError:
            pass
        schedule.addPeriodicEvent(
            self._daily_summary_tick, _DAILY_SUMMARY_TICK_SECS,
            self._daily_summary_event_name)
        conf.supybot.plugins.WebPanel.enable.addCallback(self._configCallback)
        if self.registryValue("enable"):
            self._startHttp()

    def die(self):
        if self._http_running:
            self._stopHttp()
        try:
            schedule.removeEvent(self._daily_summary_event_name)
        except KeyError:
            pass
        conf.supybot.plugins.WebPanel.enable.removeCallback(self._configCallback)
        self.__parent.die()

    def _configCallback(self):
        # Registered against the `enable` value itself (see __init__),
        # so toggling `@config plugins.WebPanel.enable` hooks/unhooks
        # live with no reload needed -- same idiom as Aka's
        # web.enable.addCallback in the bundled Aka plugin.
        if self.registryValue("enable"):
            if not self._http_running:
                self._startHttp()
        else:
            if self._http_running:
                self._stopHttp()

    def _startHttp(self):
        # Track readiness via this flag, not registryValue('enable') --
        # the config can change between hook and die/unhook, and basing
        # the unhook decision on the flag (rather than re-reading config)
        # is what keeps die() correct regardless of what happened to the
        # setting in between.
        self._callback = WebPanelCallback(self)
        httpserver.hook("panel", self._callback)
        self._http_running = True
        try:
            schedule.removeEvent(self._parted_check_event_name)
        except KeyError:
            pass
        # now=True (unlike Shild's own periodic events, which
        # deliberately wait one full interval) -- a channel already
        # parted before this plugin ever loaded/reloaded must show its
        # "Parted" annotation on the very next page load, not up to
        # partedCheckIntervalSecs (default 1 HOUR) later.
        schedule.addPeriodicEvent(
            self._run_parted_check,
            self.registryValue("partedCheckIntervalSecs"),
            self._parted_check_event_name, now=True,
        )
        try:
            schedule.removeEvent(self._controls_warm_event_name)
        except KeyError:
            pass
        # now=True, same reasoning as the parted-check event above: the
        # per-channel toggle nodes (and the /panel/controls channel
        # picker) must be populated on the very first page load after a
        # restart/reload, not up to controlsWarmIntervalSecs (default
        # 60s) later.
        schedule.addPeriodicEvent(
            self._run_controls_warm,
            self.registryValue("controlsWarmIntervalSecs"),
            self._controls_warm_event_name, now=True,
        )

    def _stopHttp(self):
        try:
            schedule.removeEvent(self._parted_check_event_name)
        except KeyError:
            pass
        try:
            schedule.removeEvent(self._controls_warm_event_name)
        except KeyError:
            pass
        try:
            schedule.removeEvent(self._announce_flush_event_name)
        except KeyError:
            pass
        self._announce_flush_armed = False
        httpserver.unhook("panel")
        self._callback = None
        self._http_running = False

    def _run_parted_check(self) -> None:
        if self._callback is not None:
            self._callback.run_parted_maintenance()

    def _run_controls_warm(self) -> None:
        if self._callback is not None:
            self._callback.run_controls_warm()
        self._dashboard = self._collect_dashboard()

    def dashboard_snapshot(self):
        """The last main-thread snapshot (dashboard.py's shape), or None
        before the first one. A plain dict: safe to read from the HTTP thread."""
        return getattr(self, "_dashboard", None)

    def _collect_dashboard(self):
        """MAIN THREAD ONLY (called from the warm event). Copies what the
        dashboard needs out of live IRC state into plain data."""
        try:
            networks = []
            for irc in list(world.ircs):
                channels = [
                    {"name": name, "opped": irc.nick in state.ops, "users": len(state.users)}
                    for name, state in list(irc.state.channels.items())
                ]
                channels.sort(key=lambda c: c["name"].lower())
                wanted = conf.supybot.networks.get(irc.network).nick() or conf.supybot.nick()
                networks.append({
                    "network": irc.network,
                    "connected": bool(getattr(irc, "afterConnect", False)),
                    "nick": irc.nick, "wanted": wanted, "channels": channels,
                })
            raids = []
            for irc in list(world.ircs):
                cb = irc.getCallback("RaidMode")
                if cb is not None:
                    raids = [(net, chan, since) for (net, chan), since
                             in sorted(cb._detector.active().items())]
                    break
            problems = []
            for irc in list(world.ircs):
                cb = irc.getCallback("Watchdog")
                if cb is not None:
                    problems = list(cb.status())
                    break
            return {"taken_at": time.time(), "networks": networks, "raids": raids,
                    "watchdog": problems}
        except Exception:
            log.exception("WebPanel: could not collect the dashboard snapshot")
            return getattr(self, "_dashboard", None)

    # ---- path resolution shared with http.py's file-backed routes ----

    def channel_log_dir(self) -> str:
        """Base directory for ChannelLogger's <network>/<channel> log
        files. Empty config derives the SAME path ChannelLogger itself
        computes (dirize("ChannelLogger") under supybot.directories.log)
        -- this only touches Limnoria's own core config, never Shild's,
        so it works whether or not Shild/ChannelLogger happen to be
        loaded in this process."""
        configured = self.registryValue("channelLogDir")
        if configured:
            return configured
        return conf.supybot.directories.log.dirize("ChannelLogger")

    def report_dir(self) -> str:
        """Directory holding Shild's daily *-report.md/-summary.json
        files. Empty config derives it from Shild's own report.dir
        registry value IF Shild's config module has been imported in
        this process (it may not be -- e.g. plugins/WebPanel/test.py
        deliberately loads only WebPanel, to prove this page degrades
        gracefully rather than erroring when Shild isn't loaded), else
        falls back to the relative default Shild itself would use."""
        configured = self.registryValue("reportDir")
        if configured:
            return configured
        shild_group = getattr(conf.supybot.plugins, "Shild", None)
        if shild_group is not None:
            try:
                return shild_group.report.dir()
            except AttributeError:
                pass
        return _DEFAULT_REPORT_DIR

    def shadow_data_path(self) -> str:
        """Path to data/shadow_decisions.jsonl for /panel/scans. Same
        empty-means-derive-from-Shild-or-fall-back pattern as
        report_dir() above."""
        configured = self.registryValue("shadowDataPath")
        if configured:
            return configured
        shild_group = getattr(conf.supybot.plugins, "Shild", None)
        if shild_group is not None:
            try:
                return shild_group.shadowDataPath()
            except AttributeError:
                pass
        return _DEFAULT_SHADOW_DATA_PATH

    def spamguard_log_path(self) -> str:
        """Path to data/spamguard_actions.jsonl for /panel/history. Same
        empty-means-derive pattern as report_dir()/shadow_data_path()
        above, reading SpamGuard's own logPath registry value."""
        spamguard_group = getattr(conf.supybot.plugins, "SpamGuard", None)
        if spamguard_group is not None:
            try:
                return spamguard_group.logPath()
            except AttributeError:
                pass
        return _DEFAULT_SPAMGUARD_LOG_PATH

    def shild_enforcement_log_path(self) -> str:
        """Path to data/enforcement_actions.jsonl (Shild's real kick+ban
        records) for /panel/history -- same derive-or-default pattern."""
        shild_group = getattr(conf.supybot.plugins, "Shild", None)
        if shild_group is not None:
            try:
                return shild_group.enforcementLogPath()
            except AttributeError:
                pass
        return _DEFAULT_SHILD_ENFORCEMENT_LOG_PATH

    def devin_log_path(self) -> str:
        """Path to Shild's devin_advice.jsonl for /panel/devin."""
        shild_group = getattr(conf.supybot.plugins, "Shild", None)
        if shild_group is not None:
            try:
                return shild_group.devin.logPath()
            except AttributeError:
                pass
        return "data/devin_advice.jsonl"

    def devin_enabled(self) -> bool:
        shild_group = getattr(conf.supybot.plugins, "Shild", None)
        if shild_group is not None:
            try:
                return bool(shild_group.devin.enabled())
            except AttributeError:
                pass
        return False

    def shild_silence_log_path(self) -> str:
        """Path to data/silence_actions.jsonl (Shild's warn-tier
        quiet/ban records) for /panel/history -- same pattern."""
        shild_group = getattr(conf.supybot.plugins, "Shild", None)
        if shild_group is not None:
            try:
                return shild_group.silenceLogPath()
            except AttributeError:
                pass
        return _DEFAULT_SHILD_SILENCE_LOG_PATH

    def human_reviews_path(self) -> str:
        """Path to Shild's human_reviews.jsonl -- where `shildreview` and
        the history page's Right/Wrong buttons record verdicts. Same
        empty-means-derive-or-default pattern as the other path helpers;
        /panel/history reads it to show each ban's existing verdict."""
        configured = self.registryValue("humanReviewsPath")
        if configured:
            return configured
        shild_group = getattr(conf.supybot.plugins, "Shild", None)
        if shild_group is not None:
            try:
                return shild_group.humanReviewsPath()
            except AttributeError:
                pass
        return _DEFAULT_HUMAN_REVIEWS_PATH

    def channelstats_callback(self):
        """Same never-cache reasoning as shild_callback() above."""
        for irc in world.ircs:
            cb = irc.getCallback("ChannelStats")
            if cb is not None:
                return cb
        return None

    def shild_callback(self):
        """The live Shild plugin instance, looked up fresh each call --
        NEVER cache this. @reload Shild constructs a new instance and
        die()s the old one; a cached reference would keep reading a dead
        instance's frozen counters and a ContextStore nothing writes to
        anymore (same reasoning as GitHubWatch's own world.ircs lookups
        -- see that plugin's module docstring). Returns None if Shild
        isn't loaded on any connected network; callers must degrade
        gracefully (a "Shild not loaded" notice, still HTTP 200), never
        error.
        """
        for irc in world.ircs:
            cb = irc.getCallback("Shild")
            if cb is not None:
                return cb
        return None

    def request_unban(self, network: str, channel: str, host: str):
        """HTTP-thread entry point: validates the three fields and schedules
        _run_unban on the main thread. Returns (ok, flash_code). Fire and
        forget: the bot logs what it lifted."""
        if not undo.valid_target(network, channel, host) or world.getIrc(network) is None:
            return False, "undo_invalid"
        name = f"webpanelUndo-{next(_undo_counter)}-{time.time()}"
        try:
            schedule.addEvent(lambda: _run_unban(network, channel, host),
                              time.time(), name=name)
        except AssertionError:
            return False, "undo_invalid"
        return True, "undo_requested"

    # ---- IRC announcements of panel writes (announce.py, 2026-12-04) ----
    #
    # request_announce runs on the HTTP thread and does exactly one
    # thing: validate the kill switch and hand the change to the main
    # thread via schedule.addEvent -- same handoff shape as
    # request_unban above, for the same reason (the HTTP thread must
    # never touch IRC state). Everything else -- message text, network
    # routing, rate limiting, actual delivery -- happens in
    # _run_announce/_announce_targets on the main thread. Every layer
    # swallows its own exceptions: a failure to announce must never
    # break or delay the write it describes (which has already happened
    # by the time request_announce is called).

    def request_announce(self, *, action: str, actor: str, detail: dict) -> None:
        """HTTP-thread entry point, called from http.py's _record_audit
        for every successful write. Never raises, never blocks."""
        try:
            if not self.registryValue("announceChanges"):
                return
            # detail["text"] is a SpamGuard term's content -- audit-log
            # data only, never announcement data (announce.py names the
            # term by category+id instead). Stripping it HERE, before
            # the main thread ever sees the dict, makes "term text can't
            # reach a channel" structural rather than a convention the
            # message builder has to remember.
            safe_detail = {k: v for k, v in (detail or {}).items() if k != "text"}
            name = f"webpanelAnnounce-{next(_announce_counter)}-{time.time()}"
            schedule.addEvent(
                lambda: self._run_announce(action, actor, safe_detail),
                time.time(), name=name)
        except Exception:
            log.exception("WebPanel: could not schedule a panel-change announcement")

    def _run_announce(self, action: str, actor: str, detail: dict) -> None:
        """MAIN THREAD ONLY (via schedule.addEvent). Builds the line,
        applies the rate limit, and sends it to each resolved report
        channel. A suppressed change arms the end-of-window flush so its
        tail is still summarised even if no further change ever comes."""
        try:
            if not self._http_running or not self.registryValue("announceChanges"):
                return
            message = announce.message_for(action, actor, detail)
            if message is None:
                return
            # Resolve destinations BEFORE spending a rate-limit slot --
            # a change that reaches no report channel anywhere isn't an
            # announcement and must not count toward (or be summarised
            # by) the 10/minute limit.
            targets = list(self._announce_targets(
                announce.networks_for(action, detail)))
            if not targets:
                return
            verdict, flush = self._announce_limiter.admit(time.time())
            if verdict != "send":
                self._arm_announce_flush()
                return
            lines = ([announce.summary_message(flush)] if flush else []) + [message]
            for irc, channel in targets:
                for line in lines:
                    try:
                        irc.sendMsg(ircmsgs.privmsg(channel, line))
                    except Exception:
                        log.exception(
                            "WebPanel: failed to send panel announcement to %s/%s",
                            irc.network, channel)
        except Exception:
            log.exception("WebPanel: panel-change announcement failed")

    def _announce_targets(self, networks):
        """MAIN THREAD ONLY. Yields (irc, channel) pairs -- one per
        network the change concerns (None = every connected network).
        The report channel is Shild's relayChannel for that network,
        else SpamGuard's (see _report_channel_for); a network that's not
        connected, has no report channel configured, or where the bot
        isn't actually in that channel contributes nothing -- the other
        networks still get the line."""
        if networks is None:
            candidates = [irc for irc in list(world.ircs)
                          if getattr(irc, "afterConnect", False)]
        else:
            candidates = []
            seen = set()
            for name in networks:
                irc = world.getIrc(name)
                # Dedupe on the CANONICAL network name -- two spellings
                # of one network ("Libera/#a" + "libera/#b" in a channel
                # list) must not announce twice to the same channel.
                if irc is None or irc.network.lower() in seen:
                    continue
                seen.add(irc.network.lower())
                candidates.append(irc)
        for irc in candidates:
            if not getattr(irc, "afterConnect", False):
                continue
            channel = self._report_channel_for(irc.network)
            if not channel:
                continue
            members = {c.lower() for c in irc.state.channels}
            if channel.lower() not in members:
                continue
            yield irc, channel

    def _report_channel_for(self, network: str) -> str:
        """MAIN THREAD ONLY. Shild's relayChannel for `network`, else
        SpamGuard's -- empty string when neither is configured. Read
        live via getSpecific (never cached): a @config change takes
        effect on the very next announcement. Only ever called for a
        CONNECTED network, which is also the case getSpecific needs for
        its network override to resolve at all."""
        for plugin_name in ("Shild", "SpamGuard"):
            group = getattr(conf.supybot.plugins, plugin_name, None)
            node = getattr(group, "relayChannel", None) if group is not None else None
            if node is None:
                continue
            try:
                value = node.getSpecific(network=network)()
            except Exception:
                continue
            if value:
                return str(value)
        return ""

    def _arm_announce_flush(self) -> None:
        """MAIN THREAD ONLY. Schedules the one-shot end-of-window flush
        that reports the suppressed backlog -- armed at most once at a
        time (a burst of suppressed changes shares the same flush)."""
        if self._announce_flush_armed:
            return
        try:
            schedule.removeEvent(self._announce_flush_event_name)
        except KeyError:
            pass
        self._announce_flush_armed = True
        schedule.addEvent(
            self._run_announce_flush,
            time.time() + announce.ANNOUNCE_WINDOW_SECS,
            name=self._announce_flush_event_name)

    def _run_announce_flush(self) -> None:
        """MAIN THREAD ONLY. Sends the single 'N more panel changes'
        summary for whatever the rate limit suppressed during the last
        window -- to every connected network's report channel (a summary
        mixes changes that may have had different targets, so global is
        the only honest destination)."""
        self._announce_flush_armed = False
        try:
            if not self._http_running or not self.registryValue("announceChanges"):
                return
            count = self._announce_limiter.take_suppressed()
            if not count:
                return
            line = announce.summary_message(count)
            for irc, channel in self._announce_targets(None):
                try:
                    irc.sendMsg(ircmsgs.privmsg(channel, line))
                except Exception:
                    log.exception(
                        "WebPanel: failed to send panel-announcement summary to %s/%s",
                        irc.network, channel)
        except Exception:
            log.exception("WebPanel: panel-announcement summary flush failed")

    # ---- daily per-network summary (dailysummary.py, 2026-12-04) ----
    #
    # Same delivery rules as change announcements: each connected
    # network's report channel (Shild's relayChannel for that network,
    # else SpamGuard's -- _report_channel_for/_announce_targets), one
    # "[daily] ..." line per network, nothing sent where no report
    # channel resolves. What differs: the CONTENT is computed once a day
    # from the JSONL logs, and the log reads are far too big for the main
    # thread (shadow_decisions.jsonl alone is >100 MB -- see stats.py's
    # module docstring), so _daily_summary_tick only decides WHETHER it's
    # time and hands the actual reading to a daemon worker thread, which
    # schedules _send_daily_summaries back onto this thread via
    # schedule.addEvent -- the same handoff shape as request_unban/
    # request_announce above.
    #
    # At-most-once-per-day is enforced by `_daily_summary_sent`
    # ({network: "YYYY-MM-DD"}, server-local date), persisted to
    # dailySummaryStatePath on every send -- so a bot restart or @reload
    # WebPanel mid-day cannot double-post, and a network that had
    # literally nothing to report still counts as sent (its one-line
    # "quiet" message IS the report).

    def _load_daily_summary_state(self) -> dict:
        """Reads dailySummaryStatePath once at plugin load. Any
        missing/corrupt file just means 'nothing sent yet' -- a bad
        state file must never keep the bot from starting."""
        try:
            data = json.loads(
                Path(self.registryValue("dailySummaryStatePath")).read_text())
            sent = data.get("sent")
            if isinstance(sent, dict):
                return {str(k): str(v) for k, v in sent.items()}
        except Exception:
            pass
        return {}

    def _save_daily_summary_state(self) -> None:
        """Best-effort persist of _daily_summary_sent. A failed write
        only risks a duplicate summary after a restart -- logged, never
        raised (the sends it records already happened)."""
        try:
            path = Path(self.registryValue("dailySummaryStatePath"))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"sent": self._daily_summary_sent}))
        except Exception:
            log.exception("WebPanel: could not save daily-summary state")

    def _daily_summary_tick(self) -> None:
        """MAIN THREAD ONLY (schedule.addPeriodicEvent, every 60s).
        Decides whether today's summary is due and, if so, kicks off the
        worker thread. Does no file I/O itself."""
        try:
            if not self.registryValue("dailySummaryEnabled"):
                return
            if self._daily_summary_running:
                return
            lt = time.localtime()
            if lt.tm_hour < int(self.registryValue("dailySummaryHour")):
                return
            today = time.strftime("%Y-%m-%d", lt)
            pending = self._daily_summary_pending(today)
            if not pending:
                return
            self._daily_summary_running = True
            paths = [self.shadow_data_path(), self.spamguard_log_path(),
                     self.shild_enforcement_log_path(), self.shild_silence_log_path()]
            threading.Thread(
                target=self._daily_summary_worker,
                args=(paths, pending, today),
                daemon=True, name="WebPanel-DailySummary").start()
        except Exception:
            self._daily_summary_running = False
            log.exception("WebPanel: daily-summary tick failed")

    def _daily_summary_pending(self, today: str) -> "list[str]":
        """MAIN THREAD ONLY. The canonical network names that BOTH have a
        resolvable report channel right now (same _announce_targets
        resolution the sends use) AND haven't been sent today's summary.
        Networks with no report channel contribute nothing -- same rule
        as announcements."""
        delivered = set()
        for irc, _channel in self._announce_targets(None):
            delivered.add(irc.network)
        return sorted(n for n in delivered
                      if self._daily_summary_sent.get(n) != today)

    def _daily_summary_worker(self, paths, pending, today) -> None:
        """WORKER THREAD ONLY -- the one place the JSONL logs are read.
        collect() is bounded only by file size, which is exactly why this
        must never run on the main IRC thread. Hands the finished
        per-network lines back to the main thread via schedule.addEvent,
        same handoff as request_announce."""
        try:
            stats, errors = dailysummary.collect(paths)
        except Exception:
            log.exception("WebPanel: daily-summary data collection failed")
            stats, errors = {}, ["daily summary data collection failed"]
        name = f"webpanelDailySummarySend-{next(_daily_summary_counter)}-{time.time()}"
        try:
            schedule.addEvent(
                lambda: self._send_daily_summaries(stats, errors, pending, today),
                time.time(), name=name)
        except Exception:
            self._daily_summary_running = False
            log.exception("WebPanel: could not schedule daily-summary send")

    def _send_daily_summaries(self, stats: dict, errors, pending,
                              today: str) -> None:
        """MAIN THREAD ONLY (via schedule.addEvent). Builds and sends each
        pending network's 1-2 lines, then marks it sent for `today` and
        persists -- marking happens even when _announce_targets resolves
        to nothing at send time (the network was deliverable a minute
        ago; re-scanning 100 MB every 60s for a channel that isn't there
        would be far worse than losing one summary, which is logged)."""
        self._daily_summary_running = False
        try:
            if not self.registryValue("dailySummaryEnabled"):
                return
            changed = False
            for network in pending:
                lines = dailysummary.message_for(
                    network, stats.get(network), errors)
                targets = list(self._announce_targets((network,)))
                if not targets:
                    log.info("WebPanel: daily summary for %s has no report "
                             "channel now; marking sent anyway", network)
                for irc, channel in targets:
                    for line in lines:
                        try:
                            irc.sendMsg(ircmsgs.privmsg(channel, line))
                        except Exception:
                            log.exception(
                                "WebPanel: failed to send daily summary to %s/%s",
                                irc.network, channel)
                self._daily_summary_sent[network] = today
                changed = True
            if changed:
                self._save_daily_summary_state()
        except Exception:
            log.exception("WebPanel: daily-summary send failed")

    def spamguard_callback(self):
        """Same never-cache reasoning as shild_callback() above -- used
        by the new /panel/controls/terms write routes (2026-08-24)."""
        for irc in world.ircs:
            cb = irc.getCallback("SpamGuard")
            if cb is not None:
                return cb
        return None

    def undernetx_callback(self):
        """Same never-cache reasoning as shild_callback() above. Not
        currently called by any route (the UndernetX per-channel toggle
        is resolved via the plain registry tree, not this accessor,
        exactly like every other controls.py entry) -- kept for
        consistency/future use, mirroring the pattern established by the
        other two accessors."""
        for irc in world.ircs:
            cb = irc.getCallback("UndernetX")
            if cb is not None:
                return cb
        return None


Class = WebPanel
