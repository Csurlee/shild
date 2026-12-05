"""Shild — AI + ML classifier analysis, with op-gated real enforcement,
for Limnoria.

Every event in an enabled channel is always analyzed and logged to
data/shadow_decisions.jsonl, regardless of anything below -- shadow-mode
logging/relay is unconditional and never gated by op status or the kill
switch (see _finish()).

**Phase 2 (Protection Mode)**: on top of that unconditional shadow log, a
`ban` verdict additionally becomes a REAL kick+ban when, and only when,
BOTH hold: the bot currently has op in that channel (checked live via
`enforcement.is_opped()`, never cached) AND the global
`protection.killSwitch` is off (it defaults to True -- a fresh deploy is
always safe even if the bot already has op somewhere at startup). `warn`
verdicts take no kick/ban action, same as before this phase -- but
(2026-09-04) CAN take a real, deliberately LESSER action of their own,
independently gated by `protection.warnSilenceEnabled` (default False):
a channel quiet (+q, where the network's ircd supports it) or a plain
ban with no kick (the fallback where it doesn't) -- see `_maybe_silence`
and plugins/Shild/silence.py.
`plugins/Shild/enforcement.py` is the ONLY module allowed to construct a
real KICK/MODE(+b/+q)/UNBAN message -- verify with:

    grep -rEn "ircmsgs\\.(kick|ban|mode)\\(" plugins/Shild/

which is expected to return exactly the lines in enforcement.py, nowhere
else (see that module's docstring).

doKick/doMode ALSO exist here, for a completely different reason: they
REACT to KICK/MODE messages the server sends us about what OTHER people
did (real ops, other bots) -- they never construct one, and are unrelated
to _maybe_enforce()'s real actions. This is free ground truth (a real
op's real decision on a real host) recorded to
data/observed_moderation.jsonl (see collector.py's build_moderation_record).
Both bail immediately if the actor is us (defensive -- the only way that
could happen is via _maybe_enforce's own kick/ban, which is filtered out
explicitly, see doKick/doMode below).
"""
from __future__ import annotations

import asyncio
import dataclasses
import functools
import itertools
import json
import threading
import time
from pathlib import Path
from typing import Optional

import aiohttp
from supybot import callbacks, conf, ircmsgs, ircutils, log, registry, schedule, world
from supybot.commands import additional, optional, wrap

from shildml import devin
from shildml import evidence as evidence_mod
from shildml import fusion
from shildml import schema
from shildml.unbans import UnbanQueue

from . import enforcement
from . import keepsettings
from . import ollama as ollama_client
from . import probation
from . import prompts
from . import proxyscan
from . import telegram
from . import telegram_commands
from .ban_ids import BanIdStore
from .budget import BudgetManager, ProviderLimits
from .classifier import ClassifierWrapper
from .collector import (Collector, build_enforcement_record, build_moderation_record,
                        build_record, build_silence_record)
from .context import ContextSnapshot, ContextStore
from .decision_cache import DecisionCache
from .reputation import ReputationConfig, ReputationGatherer, load_secrets
from .silence import SilenceRecord, SilenceStore, generate_code
from .worker import Worker

# IRC-display-only abbreviations for the phrases evidence.HostEvidence.summary()
# and fusion.py's reason templates produce. Deliberately NOT applied to
# fused.reason/evidence.summary() themselves -- those stay verbatim (they're
# what's written to shadow_decisions.jsonl and, if Ollama is ever re-enabled,
# what's injected into its prompt), so this only shortens what's actually
# rendered on IRC. Order doesn't matter: every phrase is a distinct substring.
_IRC_REASON_ABBREVIATIONS = [
    (" -- only ", " - "),
    ("AbuseIPDB abuse confidence: ", "AbuseIPDB: "),
    ("Scamalytics fraud score: ", "Scamalytics: "),
    ("IPQS fraud score: ", "IPQS: "),
    ("flagged as proxy/VPN", "Flag: proxy/VPN"),
    ("country: ", "Country: "),
    ("proxy port scan: clean", "proxy scan: clean"),
    ("clean on all blocklists checked", "clean on all blocklists"),
]

_IRC_SOURCE_ABBREVIATIONS = {
    "classifier+evidence": "clas.+evi.",
    "ollama+evidence": "ollama+evi.",
}

_IRC_ACTION_COLOR = {"ban": "red", "warn": "green", "allow": "green"}


def _irc_compact_reason(reason: str) -> str:
    for old, new in _IRC_REASON_ABBREVIATIONS:
        reason = reason.replace(old, new)
    return reason


def _irc_colorize_action(action: str) -> str:
    label = action.upper()
    colored = ircutils.mircColor(label, _IRC_ACTION_COLOR.get(action))
    return ircutils.bold(colored) if action == "ban" else colored


def _top_reputation_score(ev: Optional["evidence_mod.HostEvidence"]) -> Optional[int]:
    """Highest of AbuseIPDB/Scamalytics/IPQS -- all three are already
    0-100 fraud/abuse scales, so "highest" is directly comparable across
    providers without any normalization. None if none of them ran."""
    if ev is None:
        return None
    candidates = [
        s for s in (ev.abuseipdb_score, ev.scamalytics_score, ev.ipqs_fraud_score)
        if s is not None
    ]
    return max(candidates) if candidates else None


def _short_ban_cause(ev: Optional["evidence_mod.HostEvidence"]) -> str:
    """A short, adaptive phrase for the real kick message (2026-08-11
    request) -- picks the single most specific/severe signal available
    rather than concatenating everything the way ev.summary() does.
    Priority order: a hard/independent hit (DNSBL, bogon) is a stronger
    fact than an infrastructure classification, so those come first;
    geo_proxy+a fraud score is the exact case this format was requested
    from; progressively weaker fallbacks after that."""
    if ev is None:
        return "matches known abuse patterns"
    if ev.dronebl_type or ev.dnsbl_hits:
        return "appears to be a listed botnet/proxy host"
    if ev.is_bogon:
        return "is on an unallocated (bogon) IP range"
    has_score = _top_reputation_score(ev) is not None
    if ev.geo_proxy and has_score:
        return "appears to be on a proxy and be fraudulent"
    if ev.open_proxy_ports:
        return "has an open proxy port"
    if ev.geo_proxy:
        return "appears to be on a proxy/VPN"
    if ev.scamalytics_blacklisted:
        return "is on an external fraud blacklist"
    if has_score:
        return "appears to be fraudulent"
    return "matches known abuse patterns"


def _short_ban_score(ev: Optional["evidence_mod.HostEvidence"], classifier_confidence: float) -> int:
    """The highest reputation score if any provider ran, else the
    classifier's own confidence as a 0-100 integer (e.g. a pure
    classifier+evidence escalation with no fraud-score provider
    configured still shows SOMETHING under "score")."""
    top = _top_reputation_score(ev)
    return top if top is not None else round(classifier_confidence * 100)


# Unique names for the scheduler events _lift_pending_unban parks on the
# main thread (schedule.py's duplicate-name assert sits outside its lock,
# so never reuse one) -- same convention as WebPanel's _undo_counter.
_review_unban_counter = itertools.count()

# How long the HTTP thread waits for a handed-off review unban before
# reporting its status as unknown. The main loop normally answers in
# milliseconds; a timeout just means the lift never ran, and the pending
# unban stays queued and retries on its own schedule regardless.
_REVIEW_UNBAN_WAIT_SECS = 5.0


class Shild(callbacks.Plugin):
    """SHILD AI + ML classifier -- always logs (shadow mode); additionally
    enforces (real kick+ban) a `ban` verdict only where the bot holds op
    and the protection kill switch is off (Phase 2)."""

    # doJoin/doPrivmsg must return fast; all blocking work goes through
    # self._worker (see worker.py). `threaded` only affects command
    # methods, not event hooks, but is set False explicitly for clarity.
    threaded = False

    def __init__(self, irc):
        self.__parent = super(Shild, self)
        self.__parent.__init__(irc)
        keepsettings.install()

        self._classifier = ClassifierWrapper(self.registryValue("classifier.modelPath"))
        self._context = ContextStore()
        self._decision_cache = DecisionCache(
            ttl_secs=self.registryValue("decisionCache.ttlSecs"))
        self._worker = Worker(
            max_queue=self.registryValue("worker.maxQueue"),
            max_concurrency=self.registryValue("worker.maxConcurrency"),
        )
        self._worker.start()
        # Devin second opinions run on their own thread so a slow run can
        # never delay a real decision or enforcement.
        self._devin_worker = Worker(max_queue=4, max_concurrency=1)
        self._devin_worker.start()
        self._devin_limiter = devin.RateLimiter()
        self._devin_log = Collector(self.registryValue("devin.logPath"))
        self._collector = Collector(self.registryValue("shadowDataPath"))
        self._moderation_log = Collector(self.registryValue("moderationLogPath"))
        self._enforcement_log = Collector(self.registryValue("enforcementLogPath"))
        self._silence_log = Collector(self.registryValue("silenceLogPath"))
        self._ban_ids = BanIdStore(self.registryValue("banIdsPath"))
        self._unbans = UnbanQueue(
            self.registryValue("pendingUnbansPath"), "shild-unban",
            lift=self._lift_ban, add_event=schedule.addEvent,
            remove_event=schedule.removeEvent,
            warn=lambda text: log.warning("Shild: %s", text))
        self._unbans.restore()
        self._silences = SilenceStore(self.registryValue("silence.storePath"))
        self._session: Optional[aiohttp.ClientSession] = None  # created inside the worker loop
        self._stats = {"joins": 0, "messages": 0, "decisions": 0, "degraded": 0, "gated": 0,
                        "enforced": 0, "silenced": 0, "silence_verified": 0}
        # `self._stats[k] += 1` is a read-modify-write, not atomic, and
        # is called from both the worker thread (_finish()/
        # _maybe_enforce(), via on_result) and the main IRC thread
        # (doJoin/doPrivmsg) -- guards against a lost increment under
        # concurrent access. Found via code review, 2026-08-24 (see
        # stats_snapshot()'s docstring below, corrected in the same
        # change -- it previously and incorrectly claimed no lock was
        # needed here).
        self._stats_lock = threading.Lock()
        # ignoreList (a plain registry.SpaceSeparatedListOfStrings, read-
        # modify-write with no locking of its own) was, before the
        # WebPanel write-support feature (2026-08-24), only ever touched
        # from the main IRC thread (shildignore/shildunignore). It's now
        # ALSO reachable from the HTTP server thread (web_add_ignore/
        # web_remove_ignore below) -- a genuine lost-update race between
        # two concurrent readers-then-writers (either thread pair, or two
        # overlapping HTTP requests) without this lock: both could read
        # the same starting list, then each write back a version missing
        # the other's change. Found via a post-ship code review.
        self._ignore_list_lock = threading.Lock()
        # The thread __init__ ran on IS Limnoria's main IRC thread (plugin
        # construction always happens there) -- _lift_pending_unban below
        # uses this to tell "already on the main thread" (shildreview, and
        # tests) apart from "HTTP server thread" (web_review_ban), where
        # _unbans.lift_now's irc.state access must be handed off first.
        self._main_thread_ident = threading.get_ident()
        self._ollama_latencies_ms: list[float] = []  # bounded ring for p50/p99 in !shildstatus
        self._started_at = time.time()

        # Phase 1.5: host evidence (DNSBL/IP reputation/cloak trust) and
        # the evidence gate (downgrade gate on ban/warn, plus a narrow
        # evidence-corroborated escalation path added 2026-08-09) -- see
        # shildml/evidence.py and shildml/fusion.py for the design.
        secrets = load_secrets(self.registryValue("secretsPath"))
        self._budget = BudgetManager(
            self.registryValue("budgetPath"),
            limits={
                "ipapi": ProviderLimits(rate_per_min=self.registryValue("ipapi.rateLimitPerMinute")),
                "abuseipdb": ProviderLimits(daily_limit=self.registryValue("abuseipdb.dailyLimit")),
                "ipqs": ProviderLimits(lifetime_limit=self.registryValue("ipqs.lifetimeLimit")),
                "scamalytics": ProviderLimits(daily_limit=self.registryValue("scamalytics.dailyLimit")),
                "scamalytics2": ProviderLimits(daily_limit=self.registryValue("scamalytics.dailyLimit2")),
            },
        )
        self._reputation = ReputationGatherer(
            ReputationConfig(
                dns_timeout=self.registryValue("dnsbl.timeout"),
                dns_stagger_secs=self.registryValue("dnsbl.staggerMs") / 1000.0,
                http_timeout=self.registryValue("ipapi.timeout"),
                dnsbl_ttl=self.registryValue("dnsbl.cacheTtl"),
                geo_ttl=self.registryValue("ipapi.cacheTtl"),
                tier2_ttl=self.registryValue("dnsbl.cacheTtl"),
                abuseipdb_enabled=self.registryValue("abuseipdb.enabled"),
                abuseipdb_key=secrets["abuseipdb_key"],
                ipqs_enabled=self.registryValue("ipqs.enabled"),
                ipqs_key=secrets["ipqs_key"],
                scamalytics_enabled=self.registryValue("scamalytics.enabled"),
                scamalytics_username=secrets["scamalytics_username"],
                scamalytics_key=secrets["scamalytics_key"],
                scamalytics_username2=secrets["scamalytics_username2"],
                scamalytics_key2=secrets["scamalytics_key2"],
                scamalytics_tiering_enabled=self.registryValue("scamalytics.tieringEnabled"),
                scamalytics_tier_min_abuseipdb=self.registryValue(
                    "scamalytics.tierMinAbuseipdbScore"),
                scamalytics_tier_max_abuseipdb=self.registryValue(
                    "scamalytics.tierMaxAbuseipdbScore"),
                geoip_enabled=self.registryValue("geoip.enabled"),
                geoip_db_path=self.registryValue("geoip.dbPath"),
                blocklist_enabled=self.registryValue("blocklist.enabled"),
                blocklist_dir=self.registryValue("blocklist.dir"),
                blocklist_names=tuple(self.registryValue("blocklist.lists")),
            ),
            self._budget,
        )
        self._proxyscan_cfg = proxyscan.ProxyScanConfig(
            enabled=self.registryValue("proxyscan.enabled"),
            connect_timeout=self.registryValue("proxyscan.connectTimeout"),
            overall_timeout=self.registryValue("proxyscan.overallTimeout"),
        )
        self._evidence_thresholds = evidence_mod.EvidenceThresholds(
            abuseipdb_bad=self.registryValue("evidence.abuseipdbThreshold"),
            ipqs_bad=self.registryValue("evidence.ipqsThreshold"),
            scamalytics_bad=self.registryValue("evidence.scamalyticsThreshold"),
            require_hard_evidence_for_ban=self.registryValue(
                "evidence.requireHardEvidenceForBan"),
            scamalytics_extreme=self.registryValue("evidence.scamalyticsExtreme"),
            abuseipdb_extreme=self.registryValue("evidence.abuseipdbExtreme"),
            ipqs_extreme=self.registryValue("evidence.ipqsExtreme"),
            enable_secondary_ban_escalation=self.registryValue(
                "evidence.enableSecondaryBanEscalation"),
        )

        # Telegram alerts (F17): token/chat id come from the same
        # gitignored secrets file as the reputation keys -- never the
        # registry. The alerter owns its own thread+event loop, so all
        # Telegram I/O stays off both the IRC and worker threads. It is
        # created whenever the secrets exist but only STARTED when
        # telegram.enabled was on at load -- flipping the setting later
        # needs @reload Shild (same capture-once convention as the other
        # registryValue reads in this __init__).
        self._telegram = None
        self._joined: dict[str, list] = {}
        self._joined_event = None
        tg_token = secrets.get("telegram_bot_token")
        tg_chat = secrets.get("telegram_chat_id")
        if tg_token and tg_chat:
            self._telegram = telegram.TelegramAlerter(
                token=tg_token, chat_id=tg_chat,
                on_review=self._telegram_review,
                on_command=self._telegram_command,
                max_per_hour=self.registryValue("telegram.maxPerHour"),
                store_path=self.registryValue("telegram.pendingPath"),
            )
            if self.registryValue("telegram.enabled"):
                # /status must not read irc.state from the Telegram thread,
                # so the main loop keeps a copy of the joined channels.
                self._joined_event = f"shildJoined-{id(self)}"
                self._snapshot_joined()
                try:
                    schedule.removeEvent(self._joined_event)
                except KeyError:
                    pass
                schedule.addPeriodicEvent(self._snapshot_joined, 60,
                                          name=self._joined_event, now=False)
                self._telegram.start()
        elif self.registryValue("telegram.enabled"):
            log.warning(
                "Shild: telegram.enabled is set but telegram_bot_token/"
                "telegram_chat_id are missing from the secrets file -- "
                "alerts disabled")

        # Scheduler events are global and survive plugin reload, so use a
        # name unique to this instance and always clear it first.
        self._reload_event_name = f"shildClassifierReload-{id(self)}"
        try:
            schedule.removeEvent(self._reload_event_name)
        except KeyError:
            pass
        schedule.addPeriodicEvent(
            self._classifier.reload_if_needed,
            self.registryValue("classifier.reloadCheckSecs"),
            self._reload_event_name, now=False,
        )

        # 2026-08-06: announce a new daily shadow-data review report (see
        # scripts/daily_data_analysis.sh) to each network's relayChannel
        # once, the first time this instance notices it -- persisted to a
        # marker file in report.dir so a restart mid-day doesn't re-announce
        # the same report. Cheap directory listing, no worker thread needed
        # (unlike Ollama/GitHubWatch's polling, nothing here blocks on I/O
        # slow enough to matter on Limnoria's main loop).
        self._last_announced_report = self._load_last_announced_report()
        self._report_event_name = f"shildReportCheck-{id(self)}"
        try:
            schedule.removeEvent(self._report_event_name)
        except KeyError:
            pass
        schedule.addPeriodicEvent(
            self._check_new_report,
            self.registryValue("report.checkIntervalSecs"),
            self._report_event_name, now=False,
        )

        self._pin_network_values()
        self._pin_event_name = f"shildPinNetworkValues-{id(self)}"
        try:
            schedule.removeEvent(self._pin_event_name)
        except KeyError:
            pass
        schedule.addPeriodicEvent(
            self._pin_network_values, 60, self._pin_event_name, now=False)

        # 2026-09-04: warn-tier silence auto-lift (see _maybe_silence/
        # _sweep_expired_silences below) -- a periodic sweep, not a
        # one-shot schedule.addEvent per silence, so a bot restart mid-
        # window doesn't need to re-derive/reschedule anything: the
        # sweep just re-discovers whatever's still in SilenceStore and
        # keeps checking every silence.checkIntervalSecs regardless.
        self._silence_sweep_event_name = f"shildSilenceSweep-{id(self)}"
        try:
            schedule.removeEvent(self._silence_sweep_event_name)
        except KeyError:
            pass
        schedule.addPeriodicEvent(
            self._sweep_expired_silences,
            self.registryValue("silence.checkIntervalSecs"),
            self._silence_sweep_event_name, now=False,
        )

    def _pin_network_values(self) -> None:
        """2026-08-22: relayChannel (registerNetworkValue) is only
        persisted through a clean shutdown's registry write-back if it was
        actually READ during this process's run -- a network override
        sitting untouched in the conf file for a short-lived process
        silently gets dropped from the NEXT write-back, with zero error or
        log trace either way (_relay() just no-ops on an empty channel).
        Confirmed live: this repeatedly dropped a working relayChannel
        override across ordinary restarts, meaning real ban/warn decisions
        went completely unannounced with no visible sign anything was
        wrong. Force-activates every configured network's relayChannel by
        immediately writing it back to its own current value (a genuine
        .setValue(), not just a read) -- guarantees it survives the next
        write-back regardless of whether real relay traffic happens to
        occur first. A network with no relayChannel configured at all is
        untouched (writing back an empty string would create a spurious
        override where none was ever intended).

        Called both once from __init__ AND on a 60-second periodic timer,
        not just once -- confirmed live that a single __init__-time call
        is NOT enough: getSpecific(network=X) silently falls back to the
        bare (unset) value whenever world.getIrc(X) isn't registered yet
        at that exact moment (registry.py's own network-validity check),
        and Undernet's own connection sequence (~15-45s to fully sync,
        already documented elsewhere in this file) routinely hasn't
        finished by the time Shild's single, process-wide __init__ runs
        -- so Undernet's relayChannel was silently skipped by the very
        first version of this fix while Libera's worked, with the two
        indistinguishable without added diagnostic logging to tell them
        apart. The periodic retry is what actually closes the gap once
        every configured network has finished connecting; it stays cheap
        and harmless to keep running indefinitely afterward."""
        for network in conf.supybot.networks():
            current = self.registryValue("relayChannel", network=network)
            if current:
                self.setRegistryValue("relayChannel", current, network=network)
            # A quiet channel's switch may not be read for hours, and an
            # unread value can be dropped on write-back the same way.
            try:
                channels = conf.supybot.networks.get(network).channels()
            except registry.NonExistentRegistryEntry:
                continue
            for channel in channels:
                if self.registryValue("enabled", channel, network):
                    self.setRegistryValue("enabled", True, channel, network)

    def _sweep_expired_silences(self) -> None:
        """Periodic (silence.checkIntervalSecs) -- lifts any warn-tier
        silence whose expires_at has passed without a successful
        `verify`. Looks up each record's OWN network via world.getIrc
        rather than assuming a single `irc` (this runs on a scheduler
        timer, not from an event handler, so there's no `irc` argument at
        all). A network that's currently disconnected, or a channel where
        the bot doesn't currently hold op (the server would reject the
        MODE), keeps its record in SilenceStore so a later sweep tries
        again, rather than leaking a mode nobody will ever lift.
        """
        for record in self._silences.prune_expired(now=time.time()):
            live_irc = world.getIrc(record.network)
            if live_irc is None or not enforcement.is_opped(live_irc, record.channel):
                # Put it back -- prune_expired already removed it, but we
                # couldn't actually lift the real mode this pass.
                self._silences.add(record)
                continue
            try:
                enforcement.lift_silence(live_irc, record.channel, record.mask,
                                          record.mode_char)
            except Exception:
                log.exception("Shild: failed to auto-lift silence %s in %s/%s",
                              record.mask, record.network, record.channel)

    def _lift_ban(self, record) -> bool:
        """Send one due unban. False = not possible yet, retry later."""
        live_irc = world.getIrc(record["network"])
        if live_irc is None:
            return False
        channel, mask = record["channel"], record["mask"]
        if record["via"] == "x":
            x_cb = live_irc.getCallback("UndernetX")
            return x_cb is not None and bool(x_cb.unban_via_x(live_irc, channel, mask))
        if not enforcement.is_opped(live_irc, channel):
            return False
        enforcement.unban(live_irc, channel, mask)
        return True

    def die(self):
        try:
            schedule.removeEvent(self._reload_event_name)
        except KeyError:
            pass
        try:
            schedule.removeEvent(self._report_event_name)
        except KeyError:
            pass
        try:
            schedule.removeEvent(self._pin_event_name)
        except KeyError:
            pass
        try:
            schedule.removeEvent(self._silence_sweep_event_name)
        except KeyError:
            pass
        self._unbans.stop()
        self._worker.stop()
        self._devin_worker.stop()
        if self._joined_event is not None:
            try:
                schedule.removeEvent(self._joined_event)
            except KeyError:
                pass
        if self._telegram is not None:
            self._telegram.stop()
        self.__parent.die()

    # ---- helpers ----

    def _enabled(self, irc, channel: str) -> bool:
        return self.registryValue("enabled", channel, irc.network)

    def _is_ignored(self, host: str) -> bool:
        return host.lower() in {h.lower() for h in self.registryValue("ignoreList")}

    def _thresholds(self) -> fusion.Thresholds:
        return fusion.Thresholds(
            classifier_act=self.registryValue("thresholds.classifierAct"),
            ollama_act=self.registryValue("thresholds.ollamaAct"),
            classifier_act_with_evidence=self.registryValue(
                "thresholds.classifierActWithEvidence"),
            classifier_ban_secondary_floor=self.registryValue(
                "thresholds.classifierBanSecondaryFloor"),
        )

    def _format_decision(self, tag: str, nick: str, ident: str, host: str,
                          location: str, fused: fusion.FusedDecision) -> str:
        """The exact text of a decision line -- the one place this format
        is built, so a live [shadow] relay and !shildcheck's [shadow-manual]
        reply can never drift apart. `tag` is "shadow" for a real event,
        "shadow-manual" for an operator-triggered lookup. The action word
        is mIRC-colored and the evidence/reason text is abbreviated for
        IRC display only -- see _irc_compact_reason()'s docstring-level
        comment above the constants for why fused.reason itself is never
        touched.
        """
        action_label = _irc_colorize_action(fused.action)
        source_label = _IRC_SOURCE_ABBREVIATIONS.get(fused.source, fused.source)
        reason = _irc_compact_reason(fused.reason)
        return (
            f"[{tag}] {action_label} {nick} ({ident}@{host}) in "
            f"{location} via {source_label} ({fused.confidence:.0%}): {reason}"
        )

    @staticmethod
    def _queue_wrapped(irc, target: str, text: str) -> None:
        """Queues `text` as one or more PRIVMSGs to `target`, splitting on
        a safe IRC line-length boundary. irc.queueMsg() with a raw
        ircmsgs.privmsg() (unlike irc.reply()'s own more-system) does no
        length checking at all -- a long decision line (a verbose evidence
        summary can easily run past 512 bytes) was getting silently
        truncated mid-word by the server with no indication anything was
        cut off. 400 is a conservative budget under the 512-byte IRC line
        limit, leaving room for the server-added ":nick!user@host PRIVMSG
        target :" framing this side can't know exactly in advance."""
        for chunk in ircutils.wrap(text, 400):
            irc.queueMsg(ircmsgs.privmsg(target, chunk))

    def _relay(self, irc, text: str) -> None:
        relay_chan = self.registryValue("relayChannel", network=irc.network)
        if not relay_chan:
            return
        try:
            self._queue_wrapped(irc, relay_chan, text)
        except Exception:
            log.exception("Shild: failed to relay shadow decision")

    # ---- daily report (scripts/daily_data_analysis.sh) ----

    def _report_dir(self) -> Path:
        return Path(self.registryValue("report.dir"))

    def _report_state_path(self) -> Path:
        return self._report_dir() / ".last_announced"

    def _load_last_announced_report(self) -> str:
        try:
            return self._report_state_path().read_text().strip()
        except OSError:
            return ""

    def _save_last_announced_report(self, name: str) -> None:
        try:
            self._report_dir().mkdir(parents=True, exist_ok=True)
            self._report_state_path().write_text(name)
        except OSError:
            log.exception("Shild: failed to persist last-announced report marker")

    def _latest_report_path(self) -> Optional[Path]:
        try:
            candidates = sorted(self._report_dir().glob("*-report.md"))
        except OSError:
            return None
        return candidates[-1] if candidates else None

    @staticmethod
    def _parse_flagged_hosts(text: str) -> Optional[list[str]]:
        """Extract '- FLAG: ...' lines from a report's '## Flagged hosts'
        section -- see scripts/daily_data_analysis.sh's prompt, which
        requires the daily review agent to lead every report with this
        exact, machine-parseable section (added 2026-08-10 so the most
        actionable part of the report -- specific hosts worth a human's
        attention -- drives the IRC excerpt/!shildreport reply instead of
        whatever prose happened to come first).

        Returns None when no '## Flagged hosts' heading is found at all
        -- an older report written before this format existed, or the
        agent didn't follow instructions -- so callers can fall back to
        the previous whole-body excerpt instead of silently showing
        nothing. Returns [] (not None) for an explicit '- FLAG: none'
        line: that is a real, structured "nothing today" answer, distinct
        from "the format wasn't found at all".
        """
        flag_prefix = "- flag:"
        in_section = False
        found_section = False
        flags: list[str] = []
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.lower().startswith("## flagged hosts"):
                in_section = True
                found_section = True
                continue
            if in_section and stripped.startswith("##"):
                break  # next section -- stop collecting
            if in_section and stripped.lower().startswith(flag_prefix):
                value = stripped[len(flag_prefix):].strip()
                if value and value.lower() != "none":
                    flags.append(value)
        return flags if found_section else None

    @classmethod
    def _report_excerpt(cls, path: Path, limit: int = 350) -> str:
        text = path.read_text().strip()

        flags = cls._parse_flagged_hosts(text)
        if flags is not None:
            if not flags:
                return "nothing flagged today"
            prefix = f"{len(flags)} flagged: "
            joined = "; ".join(flags)
            budget = max(limit - len(prefix), 0)
            if len(joined) > budget:
                joined = joined[:budget].rsplit(" ", 1)[0] + "..."
            return prefix + joined

        # Fallback for a report with no '## Flagged hosts' section (older
        # format, or the agent didn't follow instructions) -- reproduces
        # the original whole-body-truncated behavior so nothing breaks.
        lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
        body = " ".join(" ".join(lines).split())  # collapse to one line, normalize whitespace
        if len(body) <= limit:
            return body
        return body[:limit].rsplit(" ", 1)[0] + "..."

    def _check_new_report(self) -> None:
        if not self.registryValue("report.announce"):
            return
        latest = self._latest_report_path()
        if latest is None or latest.name == self._last_announced_report:
            return
        self._last_announced_report = latest.name
        self._save_last_announced_report(latest.name)
        try:
            excerpt = self._report_excerpt(latest)
        except OSError:
            log.exception("Shild: failed to read new daily report %s", latest)
            return
        text = f"[daily report] {excerpt} -- !shildreport for more"
        for irc in world.ircs:
            self._relay(irc, text)

    # ---- event hooks ----

    def doJoin(self, irc, msg):
        channel = msg.channel
        if channel is None or msg.nick == irc.nick:
            return
        if not self._enabled(irc, channel) or not msg.host:
            return
        with self._stats_lock:
            self._stats["joins"] += 1
        self._handle_event(irc, msg, event_type="join")

    def doPrivmsg(self, irc, msg):
        channel = msg.channel
        if channel is None or msg.nick == irc.nick:
            return  # ignore private messages and our own output
        if not self._enabled(irc, channel) or ircmsgs.isCtcp(msg):
            return
        if not self.registryValue("messageAnalysis", channel, irc.network):
            return  # joins still analyzed -- see config.py's messageAnalysis docstring
        with self._stats_lock:
            self._stats["messages"] += 1
        self._handle_event(irc, msg, event_type="message")

    def doKick(self, irc, msg):
        """Observes a kick made by SOMEONE ELSE -- never by us (see module
        docstring). This is the free ground truth an op's real decision
        gives us: no Ollama call, no evidence lookup, just a synchronous
        classifier read (if we know enough about the target) and a JSONL
        record, purely for later analysis.
        """
        channel = msg.channel
        if channel is None or not self._enabled(irc, channel):
            return
        if msg.nick == irc.nick:
            return  # our own real kick (_maybe_enforce) -- never double-counted as "observed"
        network = irc.network
        reason = msg.args[2] if len(msg.args) > 2 else ""
        for target_nick in msg.args[1].split(','):
            identity = self._context.identity_for_nick(network, target_nick)
            target_ident, target_host = identity if identity else (None, None)
            classifier_result = None
            if target_ident and target_host:
                classifier_result = self._classifier.predict(target_nick, target_ident, target_host)
            record = build_moderation_record(
                network=network, channel=channel, event_type="kick",
                actor_nick=msg.nick, actor_ident=msg.user, actor_host=msg.host,
                target_nick=target_nick, target_ident=target_ident, target_host=target_host,
                reason=reason, classifier=classifier_result,
            )
            try:
                self._moderation_log.write(record)
            except Exception:
                log.exception("Shild: failed to write observed kick record")

    def doMode(self, irc, msg):
        """Observes a ban/quiet (+b/+q) set by SOMEONE ELSE -- see doKick
        above and the module docstring. A ban mask in the standard
        nick!ident@host form carries the host directly; we extract it
        best-effort for later evidence cross-referencing, but never run
        the classifier here (a mask's nick/ident portion is usually a
        wildcard, not a real identity, so a prediction from it would be
        meaningless).
        """
        channel = msg.channel
        if channel is None or not self._enabled(irc, channel):
            return
        if msg.nick == irc.nick:
            return  # our own real ban/quiet (_maybe_enforce/_maybe_silence) -- never
                     # double-counted as "observed" moderation by someone else
        network = irc.network
        for mode, value in ircutils.separateModes(msg.args[1:]):
            if mode not in ('+b', '+q') or not value:
                continue
            target_host = value.rsplit('@', 1)[-1] if '@' in value else None
            record = build_moderation_record(
                network=network, channel=channel, event_type="ban",
                actor_nick=msg.nick, actor_ident=msg.user, actor_host=msg.host,
                target_nick=None, target_ident=None, target_host=target_host,
                ban_mask=value,
            )
            try:
                self._moderation_log.write(record)
            except Exception:
                log.exception("Shild: failed to write observed ban record")

    # ---- decision pipeline ----

    def _handle_event(self, irc, msg, event_type: str) -> None:
        network = irc.network
        channel = msg.channel
        nick, ident, host = msg.nick, msg.user, msg.host
        account = msg.server_tags.get("account") if msg.server_tags else None
        text = msg.args[1] if event_type == "message" and len(msg.args) > 1 else ""

        # Snapshot BEFORE any evaluation -- see context.py docstring for
        # why this ordering is the structural fix for the old system's
        # in_global_bad label-leakage bug.
        ctx = self._context.snapshot(network, channel, nick, ident, host, account=account)
        self._context.record_event(network, channel, event_type, nick, host=host, detail=text)

        classifier_result = self._classifier.predict(
            nick, ident, host, join_rate=ctx.join_rate,
            account_present=ctx.account_present, cross_chan_count=ctx.cross_chan_count,
        )

        if self._is_ignored(host):
            # Admin override (shildignore) is conclusive on its own --
            # skip evidence/Ollama entirely, same as Tier 0 trust below,
            # but classifier_result is still recorded (informational
            # only, not used) for later analysis. See
            # shildml.fusion.ignored_bypass's docstring for why this is
            # NOT the same training-label trustworthiness as trust
            # bypass (source="trust", label_quality="ok").
            fused = fusion.ignored_bypass(host)
            self._finish(irc, network, channel, event_type, nick, ident, host, account,
                         ctx, classifier_result, None, fused, fused, None, None)
            return

        if self.registryValue("decisionCache.enabled"):
            cached = self._decision_cache.get(network, host)
            if cached is not None:
                # Same host, already decided recently -- see
                # decision_cache.py's module docstring for the real
                # incident this fixes (a flapping client re-triggering
                # the full evidence pipeline every 15-90s) and why this
                # is keyed by host, not (nick, host). Skips the shadow-log
                # write and relay (neither carries anything new) but
                # still runs real enforcement if newly eligible -- op
                # status or the kill switch could have changed since the
                # cached decision was made.
                cached_fused, cached_evidence = cached
                enforced = self._maybe_enforce(irc, network, channel, nick, ident, host,
                                               cached_fused, cached_evidence)
                self._maybe_probation(irc, network, channel, event_type, nick, ident,
                                      host, account, classifier_result, cached_fused,
                                      cached_evidence, enforced)
                return
            if self._decision_cache.is_in_flight(network, host):
                # A burst of near-simultaneous events for this same
                # host, arriving before the FIRST one's own evaluation
                # has resolved (real incident, 2026-08-16 -- see
                # decision_cache.py's module docstring). Nothing to
                # enforce with yet, and the in-flight evaluation's own
                # _finish() already covers this host once it resolves --
                # drop this event outright rather than dispatching a
                # redundant worker task.
                return

        thresholds = self._thresholds()
        classifier_confident = (
            classifier_result is not None
            and classifier_result.confidence >= thresholds.classifier_act
        )

        evidence_enabled = self.registryValue("evidence.enabled")
        ollama_enabled = self.registryValue("ollama.enabled")

        # Tier 0 evidence (cloak trust, account presence) is pure/local --
        # no I/O -- so it's always cheap to check up front, regardless of
        # whether the classifier was confident. Computed once, reused by
        # both branches below.
        tier0_ev = None
        if evidence_enabled:
            cloak, trust_tier, is_tor_gateway = evidence_mod.classify_cloak(host)
            if trust_tier != evidence_mod.TRUST_NONE or account:
                tier0_ev = evidence_mod.HostEvidence(
                    cloak=cloak, trust_tier=trust_tier,
                    account_present=bool(account), is_tor_exit=is_tor_gateway,
                )

        if classifier_confident:
            raw = fusion.decide_raw(classifier_result, None, thresholds)
            if raw.action == "allow":
                # Nothing to gate -- no evidence needed at all.
                self._finish(irc, network, channel, event_type, nick, ident, host, account,
                             ctx, classifier_result, None, raw, raw, None, None)
                return

            # A ban/warn is on the table. If Tier 0 is already conclusive
            # (trusted cloak or a services account), the whole decision
            # resolves synchronously with no network access at all. Only
            # an inconclusive Tier 0 (a bare IP/hostname with no cloak)
            # needs the worker, and even then only for evidence lookups --
            # Ollama is skipped entirely since the classifier was already
            # confident.
            if not evidence_enabled or tier0_ev is not None:
                fused = (
                    fusion.decide(classifier_result, None, thresholds, evidence=tier0_ev,
                                   evidence_thresholds=self._evidence_thresholds)
                    if evidence_enabled else raw
                )
                self._finish(irc, network, channel, event_type, nick, ident, host, account,
                             ctx, classifier_result, None, fused, raw, None, tier0_ev)
                return
            # else: fall through to the worker for Tier 1+ (network) evidence.

        elif tier0_ev is not None:
            # Classifier wasn't confident -- previously this always fell
            # through to a full Ollama round-trip regardless of trust.
            # Analysis of the shadow corpus (2026-08-06) showed the
            # classifier has never once reached its confident-enough
            # threshold, so this was the ONLY path any event ever took --
            # meaning a trusted, cloaked, NickServ-registered user was
            # always sent through Ollama anyway, where a small model
            # doesn't reliably honor its own "trusted hosts, always allow"
            # system-prompt instruction (it stayed harmless only because
            # its confidence never cleared the acting threshold either).
            # Tier 0 trust alone is conclusive here too -- skip Ollama.
            fused = fusion.trusted_bypass(tier0_ev)
            self._finish(irc, network, channel, event_type, nick, ident, host, account,
                         ctx, classifier_result, None, fused, fused, None, tier0_ev)
            return

        config = ollama_client.OllamaConfig(
            url=self.registryValue("ollama.url"),
            model=self.registryValue("ollama.model"),
            timeout=self.registryValue("ollama.timeout"),
        )

        include_ircbl = self.registryValue("dnsbl.ircblEnabled")

        def coro_factory():
            return self._evaluate(
                classifier_confident, ollama_enabled, event_type, nick, ident, host, channel,
                account, text, ctx, config, evidence_enabled, include_ircbl,
            )

        def on_result(outcome):
            if isinstance(outcome, BaseException):
                ollama_result = None if (classifier_confident or not ollama_enabled) else \
                    fusion.OllamaResult(ok=False, degraded_reason=type(outcome).__name__)
                latency_ms = None
                ev = None
            else:
                ollama_result, latency_ms, ev = outcome
                if latency_ms is not None:
                    self._ollama_latencies_ms.append(latency_ms)
                    if len(self._ollama_latencies_ms) > 500:
                        self._ollama_latencies_ms.pop(0)
            fused_raw = fusion.decide_raw(classifier_result, ollama_result, thresholds,
                                           ollama_disabled=not ollama_enabled)
            fused = (
                fusion.decide(classifier_result, ollama_result, thresholds,
                               evidence=ev, evidence_thresholds=self._evidence_thresholds,
                               ollama_disabled=not ollama_enabled)
                if evidence_enabled and ev is not None else fused_raw
            )
            if event_type == "join":
                fused = self._listed_rule(host, fused, ev)
            self._finish(irc, network, channel, event_type, nick, ident, host, account,
                         ctx, classifier_result, ollama_result, fused, fused_raw, latency_ms, ev)
            if event_type == "join" and not classifier_confident:
                self._maybe_ask_devin(irc, network, channel, nick, ident, host,
                                       classifier_result, fused, ev)

        if self.registryValue("decisionCache.enabled"):
            self._decision_cache.mark_in_flight(network, host)
        self._worker.submit(coro_factory, on_result)

    def _listed_rule(self, host, fused, evidence):
        """fusion.apply_listed_rule() behind its switch. Only changes the
        verdict: enforcement still goes through _maybe_enforce's checks."""
        if not self.registryValue("protection.listedHostBan") or self._is_ignored(host):
            return fused
        return fusion.apply_listed_rule(fused, evidence)

    def _spamguard_banned(self, irc, network, channel, host) -> bool:
        cb = irc.getCallback("SpamGuard")
        if cb is None:
            return False
        try:
            return cb.recently_banned(network, channel, host)
        except Exception:
            log.exception("Shild: could not ask SpamGuard about %s", host)
            return False

    def _maybe_ask_devin(self, irc, network, channel, nick, ident, host,
                          classifier_result, fused, evidence) -> None:
        """Queues a Devin second opinion. It reaches enforcement only through
        the owner's armed switch plus devin.ban_rule() -- see
        shildml/devin.py."""
        rule = devin.ban_rule(evidence, classifier_result)
        if not self.registryValue("devin.enabled") or not (
                rule or devin.worth_asking(evidence)):
            return
        if self._spamguard_banned(irc, network, channel, host):
            return  # already dealt with; a second opinion would only confuse
        if not self._devin_limiter.allow(self.registryValue("devin.maxPerHour"),
                                          self.registryValue("devin.maxPerDay")):
            log.info("Shild: devin rate limit reached, not asking about %s", host)
            return
        classifier = None
        if classifier_result is not None:
            classifier = {"action": classifier_result.action,
                          "confidence": round(classifier_result.confidence, 3),
                          "scores": {name: round(p, 3) for name, p in zip(
                              fusion.VALID_ACTIONS, classifier_result.probs)}}
        sent = devin.join_data(
            nick=nick, ident=ident, host=host, network=network, channel=channel,
            evidence_summary=evidence.summary(), classifier=classifier,
            host_checks=evidence.to_dict(), rule_met=rule,
        )
        examples = devin.owner_examples(self.registryValue("devin.logPath"))
        if examples:
            sent["owner_examples"] = examples
        prompt = devin.build_join_prompt(sent)
        options = {"workdir": self.registryValue("devin.workDir"),
                   "model": self.registryValue("devin.model"),
                   "timeout": self.registryValue("devin.timeout")}

        async def ask():
            return await asyncio.get_running_loop().run_in_executor(
                None, functools.partial(devin.advise, prompt, **options))

        def on_advice(advice):
            if isinstance(advice, BaseException):
                advice = devin.Advice(False, error=type(advice).__name__)
            banned = False
            # Every check is made now, not when Devin was asked: the switch,
            # the ignore list and SpamGuard can all have changed meanwhile.
            if (advice.ok and advice.action == "ban" and rule
                    and fused.action != "ban"
                    and self.registryValue("devin.banEnabled")
                    and not self._is_ignored(host)
                    and not self._spamguard_banned(irc, network, channel, host)):
                banned = bool(self._maybe_enforce(
                    irc, network, channel, nick, ident, host,
                    dataclasses.replace(
                        fused, action="ban", confidence=advice.confidence,
                        source="devin", reason=f"devin: {advice.reason}",
                        degraded=False, degraded_reason=""),
                    evidence))
            try:
                self._devin_log.write({
                    "sent": sent, "banned": banned,
                    "ts": time.time(), "network": network, "channel": channel,
                    "nick": nick, "ident": ident, "host": host,
                    "classifier": classifier, "bot_action": fused.action,
                    **advice._asdict(),
                })
            except Exception:
                log.exception("Shild: failed to write devin advice record")
            if not advice.ok:
                log.warning("Shild: devin advice failed: %s", advice.error)
                return
            note = (" -- already banned by SpamGuard"
                    if self._spamguard_banned(irc, network, channel, host) else "")
            self._relay(irc, (
                f"[devin-advice] {_irc_colorize_action(advice.action)} {nick} "
                f"({ident}@{host}) in {network}/{channel} "
                f"({advice.confidence:.0%}, bot: {fused.action}): {advice.reason}{note}"
            ))

        self._devin_worker.submit(ask, on_advice)

    async def _evaluate(self, classifier_confident, ollama_enabled, event_type, nick, ident,
                         host, channel, account, text, ctx, ollama_config, evidence_enabled,
                         include_ircbl=True):
        """Runs on the worker thread. Gathers host evidence first (Tier
        0-3, see reputation.py/proxyscan.py) -- always, regardless of
        ollama_enabled, since evidence still enriches the record and feeds
        the gate for a confident classifier's ban/warn -- then either: (a)
        returns immediately if the classifier was already confident, or
        Ollama is disabled by config (2026-08-06), or (b) builds the
        Ollama prompt WITH the evidence summary embedded and calls Ollama.
        Returns (ollama_result, latency_ms, evidence) so the caller's
        on_result can fuse+record.

        include_ircbl (2026-08-16): False on the live join/message path by
        default (dnsbl.ircblEnabled), True always for !shildcheck -- see
        that config value's docstring and reputation.gather()'s own
        comment for why IRCBL is live-disabled but still manually
        queryable.
        """
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()

        ev = None
        if evidence_enabled:
            # proxyscan now runs concurrently with Tier 1/2 inside
            # gather() itself (2026-08-13, see reputation.py's gather()
            # docstring comment) rather than as a separate sequential
            # step here -- gather() already knows resolved_ip/trust_tier
            # by the time it decides whether to launch it, so the
            # enabled/resolved/trust-tier gate lives there now too.
            ev = await self._reputation.gather(
                self._session, host, account, allow_tier2=True,
                proxyscan_cfg=self._proxyscan_cfg, include_ircbl=include_ircbl,
            )

        if classifier_confident or not ollama_enabled:
            return None, None, ev

        evidence_summary = ev.summary() if ev is not None else ""
        if event_type == "join":
            user_prompt = prompts.build_join_prompt(
                nick, ident, host, channel,
                channel_context=ctx.channel_context, host_context=ctx.host_context,
                evidence_summary=evidence_summary,
            )
        else:
            user_prompt = prompts.build_message_prompt(
                nick, channel, text, channel_context=ctx.channel_context,
                evidence_summary=evidence_summary,
            )

        ollama_result, latency_ms = await ollama_client.analyze(
            self._session, ollama_config, prompts.SYSTEM_PROMPT, user_prompt,
        )
        return ollama_result, latency_ms, ev

    def _finish(self, irc, network, channel, event_type, nick, ident, host, account,
                ctx, classifier_result, ollama_result, fused, fused_raw, ollama_latency_ms,
                evidence) -> None:
        # Unconditional (not gated on decisionCache.enabled) so a stuck
        # in-flight marker can never survive a live toggle of that
        # setting mid-evaluation -- discard() is a harmless no-op if
        # this host was never marked in the first place (every
        # synchronous _finish() call site, which never marks in-flight
        # at all, hits exactly that no-op path).
        self._decision_cache.clear_in_flight(network, host)
        if self.registryValue("decisionCache.enabled"):
            self._decision_cache.set(network, host, fused, evidence)
        with self._stats_lock:
            self._stats["decisions"] += 1
            if fused.degraded:
                self._stats["degraded"] += 1
            if fused.gate_applied:
                self._stats["gated"] += 1

        record = build_record(
            network=network, channel=channel, event_type=event_type,
            nick=nick, ident=ident, host=host, account=account, ctx=ctx,
            classifier=classifier_result, ollama=ollama_result, fused=fused,
            fused_raw=fused_raw, evidence=evidence, ollama_latency_ms=ollama_latency_ms,
        )
        try:
            self._collector.write(record)
        except Exception:
            log.exception("Shild: failed to write shadow decision record")

        if fused.action != "allow" and not fused.degraded:
            self._relay(
                irc,
                self._format_decision("shadow", nick, ident, host,
                                       f"{network}/{channel}", fused),
            )

        enforced = self._maybe_enforce(irc, network, channel, nick, ident, host, fused, evidence)
        self._maybe_silence(irc, network, channel, nick, ident, host, fused, evidence)
        self._maybe_probation(irc, network, channel, event_type, nick, ident, host,
                              account, classifier_result, fused, evidence, enforced)
        self._maybe_alert_telegram(
            network, channel, event_type, nick, ident, host, account,
            classifier_result, fused, evidence, record)

    def _x_fallback(self, irc, channel):
        """The live UndernetX plugin instance iff X-routed enforcement
        would actually work in `channel` RIGHT NOW, else None
        (2026-08-16). Looked up fresh via irc.getCallback on every call,
        never cached -- same discipline as WebPanel's own
        shild_callback()/ChannelStats lookups (a cached reference would
        keep reading a dead instance after a `@reload UndernetX`).
        Degrades to None with zero errors if UndernetX isn't loaded at
        all, so a deployment without it behaves exactly as before this
        feature existed.
        """
        cb = irc.getCallback("UndernetX")
        if cb is None:
            return None
        try:
            return cb if cb.x_enforcement_available(irc, channel) else None
        except Exception:
            log.exception("Shild: UndernetX availability check failed")
            return None

    def _observe_only(self, network: str, channel: str) -> bool:
        wanted = ircutils.toLower(f"{network}/{channel}")
        return any(ircutils.toLower(entry) == wanted
                   for entry in self.registryValue("protection.observeOnlyChannels"))

    def _maybe_enforce(self, irc, network, channel, nick, ident, host, fused, evidence) -> None:
        """Phase 2: turns a `ban` verdict into a real kick+ban, but only
        where BOTH hold: the global kill switch is off, AND the bot can
        actually act -- either it holds real op in this channel right
        now (checked live, never cached), or (2026-08-16) it lacks op
        but UndernetX confirms a live-verified X capability there (see
        `_x_fallback` above and plugins/UndernetX/xprobe.py). `warn`
        takes no action here, same as always. This runs AFTER the
        unconditional shadow-log write/relay above -- shadow logging
        never depends on any of this.
        """
        if fused.action != "ban" or fused.degraded:
            return
        if self.registryValue("protection.killSwitch"):
            return
        if self._observe_only(network, channel):
            return

        xcb = None
        if not enforcement.is_opped(irc, channel):
            xcb = self._x_fallback(irc, channel)
            if xcb is None:
                return  # exactly today's behavior: not opped, no X fallback available

        duration = self.registryValue("protection.banDurationSecs")
        # Short, adaptive kick message (2026-08-11 request) -- built from
        # evidence's own structured fields, not fused.reason's full
        # verbose summary (still recorded verbatim in the enforcement
        # log below and in shadow_decisions.jsonl, unaffected by this --
        # IRC-display-only, same convention as _irc_compact_reason()
        # above). ban_id is assigned only once enforcement is actually
        # about to happen, not earlier -- a decision that never reaches
        # here (killswitch/not-opped-and-no-X-fallback) never consumes
        # an id.
        ban_id = self._ban_ids.next_id()
        cause = _short_ban_cause(evidence)
        score = _short_ban_score(evidence, fused.confidence)
        kick_reason = f"SHILD: {host} {cause} (score: {score}) [ID: {ban_id}]"

        mask = enforcement.ban_mask(host)
        via = "x" if xcb is not None else "native"
        try:
            if xcb is not None:
                if not xcb.enforce_ban_via_x(irc, channel, nick, mask, kick_reason,
                                              duration_secs=duration):
                    log.warning("Shild: X enforcement declined for %s in %s/%s",
                                mask, network, channel)
                    return
            else:
                mask = enforcement.enforce_ban(irc, channel, nick, host, kick_reason)
        except Exception:
            log.exception("Shild: failed to enforce ban")
            return

        unban_at = time.time() + duration
        self._unbans.add(network, channel, mask, via, unban_at)

        record = build_enforcement_record(
            id=ban_id,
            network=network, channel=channel, nick=nick, ident=ident, host=host,
            ban_mask=mask, reason=kick_reason, duration_secs=duration, unban_at=unban_at,
            fused=fused, via=via,
        )
        try:
            self._enforcement_log.write(record)
        except Exception:
            log.exception("Shild: failed to write enforcement action record")
        with self._stats_lock:
            self._stats["enforced"] += 1
        self._relay(irc, f"[shild] banned {nick}!{ident}@{host} in {network}/{channel} "
                         f"[ID: {ban_id}] -- if wrong: shildreview {ban_id} wrong")
        return True

    def _maybe_silence(self, irc, network, channel, nick, ident, host, fused, evidence) -> None:
        """2026-09-04: turns a `warn` verdict into a real but LESSER
        action -- a channel quiet, or a plain ban with no kick where the
        network's ircd has no quiet mode (see silence.quietCapable) --
        gated by protection.warnSilenceEnabled (independent of
        killSwitch/`ban` enforcement above) AND real op (no X-fallback
        here yet -- see warnSilenceEnabled's own config docstring). Runs
        AFTER _maybe_enforce, and is mutually exclusive with it in
        practice (a decision is either `ban` or `warn`, never both), but
        that's incidental, not load-bearing -- this only ever looks at
        fused.action itself.

        A repeat `warn` for a host that already has an active, untracked
        -expiry silence in THIS (network, channel) is a no-op here (still
        logged/relayed by the caller as always) -- avoids resetting the
        verify code/duration on every repeat warn from a still-connected,
        already-silenced client, which would make `verify`ing a moving
        target.
        """
        if fused.action != "warn" or fused.degraded:
            return
        if not self.registryValue("protection.warnSilenceEnabled"):
            return
        if self._observe_only(network, channel):
            return
        if not enforcement.is_opped(irc, channel):
            return
        if self._silences.get(network, channel, host) is not None:
            return

        quiet_capable = self.registryValue("silence.quietCapable", network=network)
        mode_char = "q" if quiet_capable else "b"

        try:
            mask = enforcement.enforce_silence(irc, channel, host, mode_char)
        except Exception:
            log.exception("Shild: failed to enforce warn-tier silence")
            return

        now = time.time()
        duration = self.registryValue("silence.durationSecs")
        code = generate_code()
        cause = _short_ban_cause(evidence)
        score = _short_ban_score(evidence, fused.confidence)
        reason = f"SHILD: {host} {cause} (score: {score})"
        action_word = "quieted" if mode_char == "q" else "banned (not kicked)"

        expires_at = now + duration
        self._silences.add(SilenceRecord(
            network=network, channel=channel, host=host, nick=nick, mask=mask,
            mode_char=mode_char, code=code, reason=reason,
            silenced_at=now, expires_at=expires_at,
        ))

        try:
            self._silence_log.write(build_silence_record(
                network=network, channel=channel, nick=nick, ident=ident, host=host,
                mask=mask, mode_char=mode_char, reason=reason, duration_secs=duration,
                expires_at=expires_at, fused=fused,
            ))
        except Exception:
            log.exception("Shild: failed to write silence action record")

        try:
            irc.queueMsg(ircmsgs.notice(
                nick,
                f"You've been temporarily {action_word} in {channel} on {network} "
                f"due to suspicious connection patterns ({cause}). If you believe "
                f"this is a mistake, reply here with: verify {code} "
                f"-- this lifts the restriction immediately. It also clears on its "
                f"own in {duration // 3600}h regardless.",
            ))
        except Exception:
            log.exception("Shild: failed to NOTICE silenced user %s", nick)

        with self._stats_lock:
            self._stats["silenced"] += 1

    def _maybe_probation(self, irc, network, channel, event_type, nick, ident, host,
                         account, classifier_result, fused, evidence, enforced) -> None:
        """2026-12-05 (ISC-42/43): hands a JOIN Shild let in but doubted
        to SpamGuard's probation watcher. The doubt rule itself is pure
        (plugins/Shild/probation.py's doubted()); SpamGuard owns the
        probation.minutes timer, the voice+/op-capability/registered/
        ignored-host exclusions, and ALL message watching -- this side
        only decides "was this joiner let in but doubted", and only
        ever calls across, never enforces anything itself. A joiner
        Shild actually banned (`enforced`) is gone already, so there is
        nothing to watch. Degrades to a no-op when SpamGuard isn't
        loaded, same discipline as _spamguard_banned/_x_fallback."""
        if enforced or not probation.doubted(
                event_type=event_type,
                classifier_action=getattr(classifier_result, "action", None),
                fused=fused, evidence=evidence, account=account):
            return
        cb = irc.getCallback("SpamGuard")
        if cb is None:
            return
        try:
            cb.probation_add(irc, network, channel, nick, ident=ident, host=host)
        except Exception:
            log.exception("Shild: failed to mark %s for SpamGuard probation", nick)

    # ---- Telegram alerts (F17) ----

    def _maybe_alert_telegram(self, network, channel, event_type, nick, ident,
                              host, account, classifier_result, fused,
                              evidence, record) -> None:
        """Sends one Right/Wrong review alert for a doubtful join the bot
        let in. "Doubtful" = the classifier's own top action was warn or
        ban, OR the resolved address is geo-flagged proxy/hosting. Never
        fires for trusted cloaks, services accounts, ignored hosts, a
        degraded/unusable decision, or anything the bot banned -- and a
        press only ever writes a review record (see _telegram_review),
        never an enforcement action. All Telegram I/O is on the alerter's
        own thread; this method only enqueues.
        """
        if (self._telegram is None
                or not self.registryValue("telegram.enabled")
                or event_type != "join"
                or fused.action not in ("allow", "warn")
                or fused.degraded or fused.label_quality != "ok"
                or fused.source in ("trust", "ignore")
                or account or self._is_ignored(host)):
            return
        if evidence is not None and (
                evidence.trust_tier != evidence_mod.TRUST_NONE
                or evidence.account_present):
            return
        classifier_flagged = (classifier_result is not None
                              and classifier_result.action in ("warn", "ban"))
        address_flagged = (evidence is not None
                           and (evidence.geo_proxy or evidence.geo_hosting))
        if not (classifier_flagged or address_flagged):
            return
        text = (
            "Shild let in a doubtful join:\n"
            f"{nick} ({ident}@{host})\n"
            f"{network}/{channel}\n"
            f"Decision: {telegram_commands.mark(fused.action)} "
            f"({fused.confidence:.0%}, {fused.source})"
        )
        review = {
            "target_ts": record.get("ts"),
            "network": network, "channel": channel, "nick": nick,
            "ident": ident, "host": host,
            "original_fused_action": fused.action,
        }
        if classifier_result is not None:
            text += (f"\nClassifier: "
                     f"{telegram_commands.mark(classifier_result.action)} "
                     f"({classifier_result.confidence:.0%})")
        reason = telegram_commands.why(
            {**record, "nick": nick, "ident": ident, "host": host,
             "classifier": {"action": getattr(classifier_result, "action", None)}},
            self._classifier.explain)
        if reason:
            text += "\n" + reason
        text += "\n" + telegram_commands.checks(record.get("evidence"))
        if not self._telegram.alert(review, text):
            log.info("Shild: telegram alert not sent for %s (rate limit "
                     "or alerter not running)", nick)

    def _snapshot_joined(self) -> None:
        self._joined = {irc.network: list(irc.state.channels)
                        for irc in world.ircs}

    def _telegram_status(self) -> dict:
        return {
            "uptime_secs": int(time.time() - self._started_at),
            "channels": self._joined,
            "kill_switch": self.registryValue("protection.killSwitch"),
            "devin_ban": self.registryValue("devin.banEnabled"),
            "listed_rule": self.registryValue("protection.listedHostBan"),
            "observe_only": list(self.registryValue("protection.observeOnlyChannels")),
        }

    def _telegram_command(self, command: str, argument: str) -> str:
        """Read-only (ISC-46/47). Runs on the Telegram thread."""
        return telegram_commands.answer(
            command, argument, status=self._telegram_status,
            explain=self._classifier.explain,
            joins=lambda: telegram_commands.joins_newest_first(
                self.registryValue("shadowDataPath")))

    def _telegram_review(self, record: dict, verdict: str, reviewer: str) -> None:
        """Runs on the Telegram thread when the configured chat presses
        Right/Wrong. Appends the same allow_review record shildmiss
        writes -- a press NEVER bans, silences or ignores anyone."""
        schema.write_jsonl_line(self.registryValue("humanReviewsPath"), {
            "ts": time.time(), "target_ts": record.get("target_ts"),
            "ban_id": None, "kind": "allow_review",
            "network": record["network"], "channel": record["channel"],
            "nick": record["nick"], "ident": record.get("ident"),
            "host": record["host"], "verdict": verdict,
            "original_fused_action": record.get("original_fused_action"),
            "reviewer": reviewer, "note": "telegram button",
        })

    # ---- the only command ----

    def stats_snapshot(self) -> dict:
        """A shallow copy of the live event/decision counters -- safe to
        call from off the IRC thread (WebPanel's HTTP thread does; see
        plugins/WebPanel's overview page). Each counter is incremented
        in place (`self._stats[k] += 1`) from both the worker thread and
        the main IRC thread, so both the increments and this copy go
        through `self._stats_lock` (corrected 2026-08-24 -- this
        docstring previously and incorrectly claimed no lock was needed
        here, on the mistaken assumption that `+=` was a single atomic
        reassignment rather than a read-modify-write).
        """
        with self._stats_lock:
            return dict(self._stats)

    def runtime_snapshot(self) -> dict:
        """Everything `!shildstatus` reports, as data rather than
        pre-formatted text -- both `shildstatus` below and WebPanel's
        overview page format THIS, so IRC and the web panel can never
        drift out of sync with each other. Safe to call from off the IRC
        thread (see stats_snapshot's docstring; every field read here is
        either an immutable snapshot-worthy value or, like `_stats`, a
        plain counter dict)."""
        lat = sorted(self._ollama_latencies_ms)
        p50 = lat[len(lat) // 2] if lat else None
        p99 = lat[int(len(lat) * 0.99)] if lat else None
        return {
            "uptime_secs": int(time.time() - self._started_at),
            "classifier_available": self._classifier.available,
            "classifier_schema_hash": (
                self._classifier.schema_hash if self._classifier.available else None
            ),
            "worker_running": self._worker.running,
            "worker_dropped_count": self._worker.dropped_count,
            "ollama_enabled": self.registryValue("ollama.enabled"),
            "ollama_latency_p50_ms": p50,
            "ollama_latency_p99_ms": p99,
            "stats": self.stats_snapshot(),
            "evidence_cache_size": self._reputation.cache_size(),
            "budget_stats": self._budget.stats(),
            "kill_switch": self.registryValue("protection.killSwitch"),
            "pending_unbans": len(self._unbans),
            "ignore_list_size": len(self.registryValue("ignoreList")),
            "warn_silence_enabled": self.registryValue("protection.warnSilenceEnabled"),
            "active_silences": len(self._silences),
        }

    def context_store(self) -> ContextStore:
        """Accessor so callers (WebPanel) never reach into `self._context`
        directly -- keeps ContextStore's own locking/copy-on-read
        contract (see context.py) as the one place that matters."""
        return self._context

    def shildstatus(self, irc, msg, args):
        """takes no arguments

        Reports Shild's status: classifier/model info, Ollama reachability,
        queue health, decision counts, and protection-mode state. Read-only,
        owner-only (2026-08-09) -- this plugin's commands surface real
        people's nicks/hosts/reputation data, same reasoning as WebPanel's
        auth gate.
        """
        snap = self.runtime_snapshot()
        stats = snap["stats"]
        lat_line = "ollama: disabled (classifier-only)"
        if snap["ollama_enabled"]:
            lat_line = (
                f"ollama latency p50/p99 (ms): "
                f"{snap['ollama_latency_p50_ms']}/{snap['ollama_latency_p99_ms']}"
                if snap["ollama_latency_p50_ms"] is not None
                else "ollama latency: no samples yet"
            )

        # Sent as two DELIBERATE messages, not one long line, on purpose:
        # a single long irc.reply() gets silently truncated by Limnoria's
        # own length limit and queued behind a "(1 more message)" that
        # requires the requester to know to ask for it (via the `more`
        # command) -- easy to miss entirely, which is exactly what
        # happened here. Two explicit irc.reply() calls always both
        # arrive with no follow-up action needed.
        general = [
            f"shild-py up {snap['uptime_secs']}s (always shadow-logs; enforces only where "
            f"opped and protection.killSwitch is off)",
            f"classifier: {'loaded' if snap['classifier_available'] else 'unavailable'} "
            f"(schema_hash={snap['classifier_schema_hash'][:12] if snap['classifier_schema_hash'] else 'n/a'})",
            f"worker: {'running' if snap['worker_running'] else 'STOPPED'}, "
            f"dropped={snap['worker_dropped_count']}",
            lat_line,
            f"events since restart: joins={stats['joins']} messages={stats['messages']} "
            f"decisions={stats['decisions']} degraded={stats['degraded']} "
            f"gated={stats['gated']}",
        ]
        protection = [
            f"evidence cache: {snap['evidence_cache_size']} entries | "
            f"budget: {snap['budget_stats']}",
            f"protection: killSwitch={'ON (safe)' if snap['kill_switch'] else 'OFF (live)'} "
            f"enforced={stats['enforced']} pending_unbans={snap['pending_unbans']} "
            f"ignored_hosts={snap['ignore_list_size']}",
        ]
        silence = [
            f"warn-silence: {'armed' if snap['warn_silence_enabled'] else 'disarmed'} "
            f"silenced={stats['silenced']} verified={stats['silence_verified']} "
            f"active={snap['active_silences']}",
        ]
        irc.reply(" | ".join(general))
        irc.reply(" | ".join(protection))
        irc.reply(" | ".join(silence))

    shildstatus = wrap(shildstatus, ["owner"])

    @staticmethod
    def _bool_label(value: bool) -> str:
        return "enabled" if value else "disabled"

    @staticmethod
    def _channel_value(group_value, channel: str, network: str) -> bool:
        """Reads a channel-scoped registry Value (from ANOTHER plugin's
        own registry tree, not self.registryValue -- see shildconfig's
        docstring) with the exact same network->channel->generic
        resolution `self.registryValue(name, channel, network)` uses
        internally (`getSpecific`, confirmed in callbacks.py) -- NOT a
        bare `.get(channel)()`, which would silently miss a
        network-specific override (e.g. the live conf's
        `preferXCommands.\\:undernet.#erdely` compound key) and could
        show the wrong value for a channel name shared across networks.
        """
        return group_value.getSpecific(network=network, channel=channel)()

    def shildconfig(self, irc, msg, args, channel):
        """<#channel>

        Private-message only (2026-08-22): reports the real protection
        posture for one channel in one place -- every relevant Shild,
        SpamGuard, and UndernetX config value (both the per-channel
        toggles and the global switches that still determine whether
        anything actually happens there), one `Plugin.path:
        enabled/disabled` line each. "enabled" always means the registry
        value itself reads True -- for protection.killSwitch
        specifically, that means the safety switch is ENGAGED (no real
        enforcement), the opposite of "armed".
        """
        network = irc.network
        lines = [
            f"Shild.enabled: {self._bool_label(self.registryValue('enabled', channel, network))}",
            f"Shild.messageAnalysis: "
            f"{self._bool_label(self.registryValue('messageAnalysis', channel, network))}",
            f"Shild.protection.killSwitch: "
            f"{self._bool_label(self.registryValue('protection.killSwitch'))}",
            f"Shild.protection.warnSilenceEnabled: "
            f"{self._bool_label(self.registryValue('protection.warnSilenceEnabled'))}",
            f"Shild.silence.quietCapable: "
            f"{self._bool_label(self.registryValue('silence.quietCapable', network=network))}",
            f"Shild.ollama.enabled: {self._bool_label(self.registryValue('ollama.enabled'))}",
        ]

        # Read via the plain registry tree, not self.registryValue (which
        # only ever resolves paths under Shild's OWN registered group) --
        # config values are globally addressable regardless of which
        # plugin's code reads them, same as @config itself. Gated on the
        # callback actually being loaded so a config group that was never
        # registered this process (plugin not loaded at all) can't
        # raise, rather than showing stale/meaningless values.
        if irc.getCallback("SpamGuard") is not None:
            sg = conf.supybot.plugins.SpamGuard
            for name in ("enabled", "floodEnabled", "groupFloodEnabled", "hilightEnabled",
                         "capsEnabled", "mojibakeEnabled", "raidEnabled",
                         "repeatCharsEnabled", "cloneScanEnabled"):
                value = self._channel_value(getattr(sg, name), channel, network)
                lines.append(f"SpamGuard.{name}: {self._bool_label(value)}")
            lines.append(
                f"SpamGuard.protection.killSwitch: "
                f"{self._bool_label(sg.protection.killSwitch())}")
            lines.append(
                f"SpamGuard.hostBanAutoRebanEnabled: "
                f"{self._bool_label(sg.hostBanAutoRebanEnabled())}")
        else:
            lines.append("SpamGuard: not loaded")

        # UndernetX's X-routed enforcement fallback (2026-08-16) -- only
        # meaningful on Undernet, but still shown (as its real, honestly
        # inert value) on Libera too rather than hidden, since
        # preferXCommands is a plain global-registry value with no
        # network gate of its own; a Libera channel simply never reads
        # it in practice (Shild's/SpamGuard's own _x_fallback only ever
        # calls UndernetX at all).
        if irc.getCallback("UndernetX") is not None:
            ux = conf.supybot.plugins.UndernetX.enforcement
            prefer = self._channel_value(ux.preferXCommands, channel, network)
            lines.append(f"UndernetX.enforcement.preferXCommands: {self._bool_label(prefer)}")
            lines.append(
                f"UndernetX.enforcement.xFallbackEnabled: "
                f"{self._bool_label(ux.xFallbackEnabled())}")
        else:
            lines.append("UndernetX: not loaded")

        for line in lines:
            irc.reply(line)
    shildconfig = wrap(shildconfig, ["owner", "private", "channel"])

    def verify(self, irc, msg, args, code):
        """<code>

        Redeems a warn-tier silence verification code (2026-09-04) --
        sent via NOTICE to a user Shild just quieted/banned-without-kick
        (see `_maybe_silence`, protection.warnSilenceEnabled). A correct
        code from the SAME host that was silenced lifts the restriction
        immediately. Deliberately NO capability requirement (anyone might
        legitimately have received a code) but private-message only,
        matching the NOTICE it answers -- never usable in-channel, where
        it would just leak that a code exists to onlookers.
        """
        record = self._silences.get_by_code(code.strip())
        if record is None or record.host.lower() != msg.host.lower():
            irc.reply("No matching, unexpired silence found for your current host.")
            return

        live_irc = world.getIrc(record.network)
        if live_irc is None:
            irc.reply(f"{record.network} isn't currently connected; try again shortly.")
            return
        if not enforcement.is_opped(live_irc, record.channel):
            irc.reply(f"I don't currently have op in {record.channel}, so I can't lift "
                      "the restriction yet; try again later.")
            return
        try:
            enforcement.lift_silence(live_irc, record.channel, record.mask, record.mode_char)
        except Exception:
            log.exception("Shild: failed to lift silence on verify")
            irc.reply("Verification accepted, but lifting the restriction failed -- "
                      "an operator has been notified via the logs.")
            return

        self._silences.remove(record.key())
        with self._stats_lock:
            self._stats["silence_verified"] += 1
        irc.reply(f"Verified -- restriction lifted in {record.channel} on {record.network}.")
    verify = wrap(verify, ["private", "something"])

    def shildreport(self, irc, msg, args, date):
        """[<YYYY-MM-DD>]

        Returns an excerpt of the daily shadow-data review report (see
        scripts/daily_data_analysis.sh) -- defaults to the most recent
        one. Full text is on disk at the path given in the reply.
        Owner-only (2026-08-09), same reasoning as shildstatus.
        """
        if date:
            path = self._report_dir() / f"{date}-report.md"
            if not path.exists():
                irc.error(f"No report found for {date}.")
                return
        else:
            path = self._latest_report_path()
            if path is None:
                irc.error("No daily reports yet -- see scripts/daily_data_analysis.sh.")
                return
        try:
            excerpt = self._report_excerpt(path, limit=400)
        except OSError:
            irc.error(f"Found {path} but couldn't read it.")
            return
        irc.reply(f"{path.stem}: {excerpt}")
        irc.reply(f"Full report: {path}")
    shildreport = wrap(shildreport, ["owner", additional("somethingWithoutSpaces")])

    # ---- !shildcheck (manual, on-demand host/nick lookup) ----

    def _resolve_check_target(self, irc, target: str):
        """Resolves a !shildcheck argument to (nick, ident, host), or
        None if it's neither a known nick nor host/IP-shaped. Tried in
        order:

        1. ContextStore's identity cache -- populated by any join/message
           Shild has already analyzed on this network, works even if the
           nick has since left.
        2. Limnoria's own live IrcState -- covers a currently-connected
           nick Shild has never evaluated (e.g. a channel with analysis
           off), independent of anything this plugin has recorded.
        3. Otherwise, `target` itself, treated as a bare host/IP -- but
           only if it's actually host-shaped (contains '.' or ':'), so a
           mistyped nick isn't silently misread as a hostname and fed to
           the classifier and third-party reputation providers.
        """
        network = irc.network
        identity = self._context.identity_for_nick(network, target)
        if identity is not None:
            ident, host = identity
            return target, ident, host

        try:
            hostmask = irc.state.nickToHostmask(target)
        except KeyError:
            hostmask = None
        if hostmask and ircutils.isUserHostmask(hostmask):
            _nick, ident, host = ircutils.splitHostmask(hostmask)
            return target, ident, host

        if "." in target or ":" in target:
            return target, "", target
        return None

    def _check_one_target(self, irc, nick, ident, host, *, reply_to, location, tag: str,
                           post_allow: bool, show_history: bool, channel: str = "",
                           on_done=None) -> bool:
        """The whole per-target manual check pipeline !shildcheck has
        always run -- ignore-list short-circuit, Tier 0 cloak/account
        fast path, classifier, then (only for a genuinely unresolved
        host) a worker submission for Tier 1-3 evidence. Extracted
        2026-08-22 so `shildaudit` can sweep a whole channel through the
        IDENTICAL path rather than growing a second, drifting copy of
        it -- !shildcheck itself is now a thin wrapper around this.

        Returns True if this target was submitted to the worker (i.e.
        it will spend real third-party API budget), False if it
        resolved synchronously with no network access at all.

        Preserves shildcheck's two stated safety properties unchanged,
        for the same reasons: never calls anything that writes to
        shadow_decisions.jsonl (a synthetic sample must not pollute the
        training corpus) and never enforces (no real kick/ban,
        regardless of result or kill switch).

        post_allow=False suppresses clean `allow` results entirely,
        matching the live [shadow] relay's own convention -- the
        difference between one operator-requested lookup (always
        answer) and a channel-wide sweep (one line per clean user would
        flood the reply target). on_done(action), if given, fires
        exactly once per target, on both the synchronous and the
        worker-submitted path -- the single funnel point (_send below)
        both paths share.
        """
        network = irc.network

        if show_history:
            history = self._context.nick_history_for_host(network, host, exclude_nick=nick)
            if history:
                irc.reply(f"[{tag}] {host} also seen as: {', '.join(history)}")

        def _send(fused, ev=None):
            if post_allow or fused.action != "allow":
                # queueMsg, not irc.reply() -- this can fire from the
                # worker thread's on_result callback, well after this
                # method has already returned. queueMsg is documented
                # thread-safe (see worker.py); it's also what the live
                # [shadow] relay uses for the exact same reason.
                self._queue_wrapped(
                    irc, reply_to,
                    self._format_decision(tag, nick, ident, host, location, fused),
                )
                if ev is not None:
                    self._queue_wrapped(irc, reply_to, f"[{tag}] evidence: {ev.summary()}")
            if on_done is not None:
                on_done(fused.action)

        if self._is_ignored(host):
            # Reflects reality: a live event for this host would never
            # reach the classifier/evidence pipeline either (see
            # _handle_event) -- showing a real BAN/WARN read here would
            # be misleading about what actually happens for this host.
            _send(fusion.ignored_bypass(host))
            return False

        join_rate, cross_chan_count = self._context.observed_context(network, host)
        ctx = ContextSnapshot(join_rate=join_rate, cross_chan_count=cross_chan_count,
                               account_present=False, channel_context="", host_context="")

        classifier_result = self._classifier.predict(
            nick, ident, host, join_rate=ctx.join_rate,
            account_present=ctx.account_present, cross_chan_count=ctx.cross_chan_count,
        )
        thresholds = self._thresholds()
        classifier_confident = (
            classifier_result is not None
            and classifier_result.confidence >= thresholds.classifier_act
        )
        evidence_enabled = self.registryValue("evidence.enabled")
        ollama_enabled = self.registryValue("ollama.enabled")

        tier0_ev = None
        if evidence_enabled:
            cloak, trust_tier, is_tor_gateway = evidence_mod.classify_cloak(host)
            if trust_tier != evidence_mod.TRUST_NONE:
                tier0_ev = evidence_mod.HostEvidence(
                    cloak=cloak, trust_tier=trust_tier,
                    account_present=False, is_tor_exit=is_tor_gateway,
                )

        if classifier_confident:
            raw = fusion.decide_raw(classifier_result, None, thresholds)
            if raw.action == "allow" or not evidence_enabled or tier0_ev is not None:
                fused = (
                    fusion.decide(classifier_result, None, thresholds, evidence=tier0_ev,
                                   evidence_thresholds=self._evidence_thresholds)
                    if evidence_enabled and raw.action != "allow" else raw
                )
                _send(fused, tier0_ev)
                return False
            # else: classifier confident on ban/warn, evidence enabled,
            # Tier 0 inconclusive -- fall through to the worker for
            # Tier 1+ evidence, same as a live event would.
        elif tier0_ev is not None:
            _send(fusion.trusted_bypass(tier0_ev), tier0_ev)
            return False

        config = ollama_client.OllamaConfig(
            url=self.registryValue("ollama.url"),
            model=self.registryValue("ollama.model"),
            timeout=self.registryValue("ollama.timeout"),
        )

        def coro_factory():
            # Always True, regardless of dnsbl.ircblEnabled -- a manual
            # check carries no live-enforcement risk or latency pressure,
            # and an operator investigating a host benefits from every
            # available signal (2026-08-16, see that config value's
            # docstring).
            return self._evaluate(
                classifier_confident, ollama_enabled, "join", nick, ident, host,
                channel, None, "", ctx, config, evidence_enabled, True,
            )

        def on_result(outcome):
            if isinstance(outcome, BaseException):
                ollama_result = None if (classifier_confident or not ollama_enabled) else \
                    fusion.OllamaResult(ok=False, degraded_reason=type(outcome).__name__)
                ev = None
            else:
                ollama_result, _latency_ms, ev = outcome
            fused = (
                fusion.decide(classifier_result, ollama_result, thresholds,
                               evidence=ev, evidence_thresholds=self._evidence_thresholds,
                               ollama_disabled=not ollama_enabled)
                if evidence_enabled and ev is not None else
                fusion.decide_raw(classifier_result, ollama_result, thresholds,
                                   ollama_disabled=not ollama_enabled)
            )
            _send(self._listed_rule(host, fused, ev), ev)

        self._worker.submit(coro_factory, on_result)
        return True

    def shildcheck(self, irc, msg, args, target):
        """<nick or host/IP>

        Manually runs the same classifier + evidence pipeline a live join
        would against a nick Shild has already seen (or is currently
        connected), or a bare host/IP -- and replies with the decision in
        the same format as a live [shadow] line, tagged [shadow-manual]
        so it's clearly an operator-triggered lookup rather than a real
        event. Always read-only: never writes to shadow_decisions.jsonl
        (this isn't a real event -- recording it would pollute the
        training corpus with a synthetic sample that never actually
        happened) and never enforces, regardless of the result or the
        kill switch. Owner-only (2026-08-09): it also spends real
        third-party API budget (AbuseIPDB/IPQS) per lookup.

        Also shows any OTHER nicks this host has connected as (2026-08-16,
        see context.py's nick_history_for_host) -- real ban-evasion
        detection, e.g. "also seen as: evader1, evader2" -- when there's
        any history to show; silent otherwise.
        """
        resolved = self._resolve_check_target(irc, target)
        if resolved is None:
            irc.error(f"No known nick and doesn't look like a host/IP: {target}")
            return
        nick, ident, host = resolved
        network = irc.network
        channel = msg.channel
        reply_to = channel or msg.nick
        location = f"{network}/{channel}" if channel else network

        irc.reply(f"[shadow-manual] checking {target} ({nick} {ident}@{host} on "
                  f"{network}) ...")

        self._check_one_target(
            irc, nick, ident, host, reply_to=reply_to, location=location,
            tag="shadow-manual", post_allow=True, show_history=True,
            channel=channel or "",
        )

    shildcheck = wrap(shildcheck, ["owner", "somethingWithoutSpaces"])

    def shildaudit(self, irc, msg, args, channel):
        """<#channel>

        Re-runs the full classifier + evidence pipeline (idea from
        Armour's `chanscan`, reimplemented, nothing vendored) against
        every user CURRENTLY present in <#channel> -- the people who
        joined before analysis existed, or before it was tuned, and
        were therefore never evaluated. Same per-target path as
        !shildcheck (_check_one_target), with the same two guarantees:
        never writes to shadow_decisions.jsonl, and never enforces,
        regardless of result or kill switch.

        SPENDS REAL THIRD-PARTY API BUDGET (AbuseIPDB/Scamalytics/IPQS)
        -- one lookup per user whose host isn't already answered by a
        trusted cloak, a services account, the ignore list, or a recent
        cached decision. Replies with the exact number of lookups it is
        about to spend BEFORE spending any of them, and REFUSES outright
        above auditMaxUsers (default 25) rather than truncating. Only
        non-allow results are posted, one line each; a clean sweep
        replies with a summary and nothing else.

        Deliberately does NOT require Shild.enabled for <#channel> --
        the most useful case is auditing a channel analysis was never
        turned on for.
        """
        chan_state = irc.state.channels.get(channel)
        if chan_state is None:
            irc.error(f"Not currently in {channel} (or {channel} isn't a valid channel).")
            return

        network = irc.network
        reply_to = msg.channel or msg.nick
        location = f"{network}/{channel}"

        # Phase 1 (this IRC thread, zero network access): resolve every
        # present user, dedupe by host (two nicks behind one host cost
        # one lookup), and partition into what's already resolved for
        # free vs what genuinely needs a real lookup.
        by_host: dict = {}
        raw_present = 0
        for nick in list(chan_state.users):
            if nick == irc.nick:
                continue
            try:
                hostmask = irc.state.nickToHostmask(nick)
            except KeyError:
                continue
            if not hostmask or not ircutils.isUserHostmask(hostmask):
                continue
            _n, ident, host = ircutils.splitHostmask(hostmask)
            if not host:
                continue
            raw_present += 1
            if host in by_host:
                continue
            by_host[host] = (nick, ident)

        evidence_enabled = self.registryValue("evidence.enabled")
        decision_cache_enabled = self.registryValue("decisionCache.enabled")

        free_targets = []    # (nick, ident, host) -- ignored/Tier0-conclusive,
                              # _check_one_target resolves these with zero
                              # network access on its own, no need to duplicate
                              # that logic here.
        cached_targets = []  # (nick, ident, host, fused, ev) -- a decision-
                              # cache hit. Deliberately bypasses
                              # _check_one_target entirely and replies
                              # straight from the cached tuple -- unlike
                              # !shildcheck, which never consults the cache
                              # (a manual check should genuinely re-check),
                              # a bulk sweep benefits from it as the single
                              # largest budget saver for a channel with
                              # recent traffic. Never written back to the
                              # cache either way (_check_one_target never
                              # calls _finish()).
        needs_lookup = []    # (nick, ident, host) -- genuinely dispatched,
                              # may submit to the worker.
        for host, (nick, ident) in by_host.items():
            if self._is_ignored(host):
                free_targets.append((nick, ident, host))
                continue
            if evidence_enabled:
                _cloak, trust_tier, _is_tor = evidence_mod.classify_cloak(host)
                if trust_tier != evidence_mod.TRUST_NONE:
                    free_targets.append((nick, ident, host))
                    continue
            if decision_cache_enabled:
                cached = self._decision_cache.get(network, host)
                if cached is not None:
                    cached_fused, cached_ev = cached
                    cached_targets.append((nick, ident, host, cached_fused, cached_ev))
                    continue
            needs_lookup.append((nick, ident, host))

        max_users = self.registryValue("auditMaxUsers")
        n_needs = len(needs_lookup)
        irc.reply(
            f"[shadow-audit] {channel}: {raw_present} present ({len(by_host)} distinct hosts), "
            f"{len(free_targets) + len(cached_targets)} resolved locally "
            f"(cloak/account/cached/ignored), {n_needs} need network lookups"
            + (" -- proceeding" if n_needs <= max_users else
               f" -- refusing, above plugins.Shild.auditMaxUsers ({max_users}); "
               f"raise it deliberately if you mean it")
        )
        if n_needs > max_users:
            return

        # Phase 1 output: the free results, spending nothing.
        for nick, ident, host, fused, ev in cached_targets:
            if fused.action != "allow":
                self._queue_wrapped(
                    irc, reply_to,
                    self._format_decision("shadow-audit", nick, ident, host, location, fused),
                )
                if ev is not None:
                    self._queue_wrapped(irc, reply_to, f"[shadow-audit] evidence: {ev.summary()}")
        for nick, ident, host in free_targets:
            self._check_one_target(
                irc, nick, ident, host, reply_to=reply_to, location=location,
                tag="shadow-audit", post_allow=False, show_history=False, channel=channel,
            )

        if not needs_lookup:
            return

        # Phase 2: every real lookup goes through the single worker
        # thread, so this counter needs no lock.
        remaining = [len(needs_lookup)]
        flagged = [0]

        def on_done(action):
            if action != "allow":
                flagged[0] += 1
            remaining[0] -= 1
            if remaining[0] == 0:
                self._queue_wrapped(
                    irc, reply_to,
                    f"[shadow-audit] {channel}: done -- {flagged[0]} flagged "
                    f"of {len(needs_lookup)} checked",
                )

        for nick, ident, host in needs_lookup:
            self._check_one_target(
                irc, nick, ident, host, reply_to=reply_to, location=location,
                tag="shadow-audit", post_allow=False, show_history=False,
                channel=channel, on_done=on_done,
            )

    shildaudit = wrap(shildaudit, ["owner", "channel"])

    # ---- ignore list (2026-08-10) ----

    def _last_join(self, network: str, nick: str) -> Optional[dict]:
        """The newest logged join of `nick` on `network`, looked for in
        the last 8 MB of the shadow log (the whole file is far larger)."""
        try:
            with open(self.registryValue("shadowDataPath"), "rb") as handle:
                handle.seek(max(0, handle.seek(0, 2) - 8 * 1024 * 1024))
                lines = handle.read().splitlines()
        except OSError:
            return None
        wanted = ircutils.toLower(nick)
        for line in reversed(lines):
            try:
                record = json.loads(line)
                if (record["event_type"] == "join"
                        and record["network"] == network
                        and ircutils.toLower(record["nick"]) == wanted):
                    return record
            except (ValueError, KeyError, TypeError):
                continue
        return None

    def _ban_missed(self, irc, record: dict) -> str:
        """Bans the join named by `shildmiss ... ban` through the usual
        enforcement checks; returns what happened, for the reply."""
        channel, nick, host = record["channel"], record["nick"], record["host"]
        state = irc.state.channels.get(channel)
        if state is None or nick not in state.users:
            return f"not banned: {nick} is no longer in {channel}"
        try:
            current = ircutils.hostFromHostmask(irc.state.nickToHostmask(nick))
        except KeyError:
            current = None
        if current != host:
            return f"not banned: {nick} now has a different or unknown host"
        if self.registryValue("protection.killSwitch"):
            return "not banned: the kill switch is on"
        if self._observe_only(irc.network, channel):
            return f"not banned: {channel} is watch-only"
        fused = fusion.FusedDecision(
            action="ban", confidence=1.0, source="owner",
            reason="owner: shildmiss")
        evidence = evidence_mod.HostEvidence.from_dict(record.get("evidence") or {})
        if self._maybe_enforce(irc, irc.network, channel, nick,
                               record.get("ident"), host, fused, evidence):
            return "banned now"
        return f"not banned: no op in {channel}, or the ban failed (see the log)"

    def shildmiss(self, irc, msg, args, nick, ban):
        """<nick> [ban]

        Records that Shild should have banned <nick>, using that nick's
        newest logged join on this network. With "ban" it also bans them
        now, if they are still there with the same host and the kill
        switch, watch-only list and op checks allow it. Owner-only.
        """
        record = self._last_join(irc.network, nick)
        if record is None:
            irc.error(f"No recent join logged for {nick} on {irc.network}.")
            return
        action = (record.get("fused") or {}).get("action")
        if action == "ban":
            irc.error(f"Shild already decided to ban that join of {nick}.")
            return
        try:
            schema.write_jsonl_line(self.registryValue("humanReviewsPath"), {
                "ts": time.time(), "target_ts": record["ts"], "ban_id": None,
                "kind": "allow_review", "network": record["network"],
                "channel": record["channel"], "nick": record["nick"],
                "ident": record.get("ident"), "host": record["host"],
                "verdict": "ban", "original_fused_action": action,
                "reviewer": msg.nick, "note": "shildmiss",
            })
        except OSError:
            log.exception("Shild: failed to write human review")
            irc.error("Could not save the mark; nothing was changed.")
            return
        done = self._ban_missed(irc, record) if ban else "nothing banned"
        irc.reply(f"Marked {record['nick']} ({record['host']}) in "
                  f"{record['channel']} as should-ban; the bot said {action}. "
                  f"{done[0].upper()}{done[1:]}.")
    shildmiss = wrap(shildmiss, [
        "owner", "somethingWithoutSpaces", optional(("literal", ("ban",)))])

    def shildignore(self, irc, msg, args, target):
        """<nick or host/IP>

        Adds a host to Shild's ignore list -- future joins/messages from
        it resolve straight to allow, skipping the classifier/evidence/
        Ollama pipeline entirely (see shildml.fusion.ignored_bypass).
        For a known friend, the operator's own second bot, or anything
        else that shouldn't be judged. <nick or host/IP> is resolved the
        same way !shildcheck resolves its target -- a nick is turned
        into ITS CURRENT HOST right now, a one-time snapshot (a bare
        nick is never stored, since anyone could take it later).
        Owner-only, same reasoning as every other Shild command.
        """
        resolved = self._resolve_check_target(irc, target)
        if resolved is None:
            irc.error(f"No known nick and doesn't look like a host/IP: {target}")
            return
        host = resolved[2]
        # Locked (2026-08-24, found via code review): ignoreList is now
        # also reachable from the HTTP thread (web_add_ignore/
        # web_remove_ignore below) -- see self._ignore_list_lock's own
        # comment in __init__ for the lost-update race this closes.
        with self._ignore_list_lock:
            if self._is_ignored(host):
                already = True
            else:
                already = False
                hosts = self.registryValue("ignoreList")
                self.setRegistryValue("ignoreList", sorted(hosts + [host]))
        if already:
            irc.reply(f"{host} is already on the ignore list.")
            return
        irc.replySuccess(f"{host} added to the ignore list.")
    shildignore = wrap(shildignore, ["owner", "somethingWithoutSpaces"])

    def _find_ban(self, ban_id: int) -> Optional[dict]:
        found = None
        for record in schema.read_jsonl(self._enforcement_log.path):
            if isinstance(record, dict) and record.get("id") == ban_id:
                found = record  # the latest wins
        return found

    def _find_review(self, ban_id: int) -> Optional[dict]:
        """The latest human-review record for ban_id, or None. The
        reviews file is append-only and human-paced (one line per
        shildreview/web click), so a whole-file scan is cheap and is the
        only way to be sure an old verdict isn't missed by a tail read."""
        found = None
        for record in schema.read_jsonl(self.registryValue("humanReviewsPath")):
            if isinstance(record, dict) and record.get("ban_id") == ban_id:
                found = record  # the latest wins
        return found

    def _lift_pending_unban(self, network: str, channel: str, mask: str):
        """`self._unbans.lift_now`'s tri-state (True sent / False retrying
        / None nothing pending), callable from EITHER thread. The IRC
        command path already runs on the main thread and calls it
        directly; the WebPanel HTTP thread must never touch irc.state
        (see web_add_ignore's docstring for the standing rule), so there
        the call is parked on Limnoria's scheduler and the result awaited
        briefly. "timeout"/"unscheduled" mean the lift never ran -- the
        pending unban simply stays queued and retries on its own timer,
        so reporting them as unknown is honest, never a lost unban."""
        if threading.get_ident() == self._main_thread_ident:
            return self._unbans.lift_now(network, channel, mask)
        box = {}
        done = threading.Event()

        def job():
            try:
                box["value"] = self._unbans.lift_now(network, channel, mask)
            except Exception:
                log.exception("Shild: review unban of %s in %s/%s failed",
                              mask, network, channel)
                box["value"] = False
            finally:
                done.set()

        try:
            name = f"shildReviewUnban-{next(_review_unban_counter)}-{time.time()}"
            schedule.addEvent(job, time.time(), name=name)
        except AssertionError:
            return "unscheduled"
        done.wait(_REVIEW_UNBAN_WAIT_SECS)
        return box.get("value", "timeout")

    def _review_ban(self, ban_id: int, verdict: str, reviewer: str,
                    note: str = "") -> dict:
        """The ONE code path behind both `shildreview` (IRC, owner-only)
        and `web_review_ban` (the panel's Right/Wrong buttons) -- they
        cannot drift because there is only this. `verdict` is "right" or
        "wrong"; `reviewer` is whoever is recorded as having judged it
        (the IRC nick, or the panel's authenticated username). Returns a
        result dict; `status` is one of "unknown"/"incomplete"/"already"/
        "unwritable"/"ok". On "ok" the review line is already written and
        (for "wrong") the host is on the ignore list and any pending
        unban has been lifted or queued -- callers only format the reply.

        Safe to call from the HTTP thread: _find_ban/_find_review are
        file reads, write_jsonl_line is a file append, the ignoreList
        write takes _ignore_list_lock (same as web_add_ignore), and the
        one irc.state-touching step goes through _lift_pending_unban's
        main-thread handoff."""
        record = self._find_ban(ban_id)
        if record is None:
            return {"status": "unknown", "ban_id": ban_id}
        try:
            network, channel = record["network"], record["channel"]
            target, mask = record["target"], record["ban_mask"]
            host = target["host"]
        except (KeyError, TypeError):
            return {"status": "incomplete", "ban_id": ban_id}
        prior = self._find_review(ban_id)
        if prior is not None:
            return {"status": "already", "ban_id": ban_id, "prior": prior}
        wrong = verdict == "wrong"
        try:
            schema.write_jsonl_line(self.registryValue("humanReviewsPath"), {
                "ts": time.time(), "target_ts": record.get("ts"), "ban_id": ban_id,
                "network": network, "channel": channel,
                "nick": target.get("nick"), "ident": target.get("ident"), "host": host,
                "verdict": "allow" if wrong else "ban",
                "original_fused_action": (record.get("fused_decision") or {}).get("action"),
                "reviewer": reviewer, "note": note or "",
            })
        except OSError:
            log.exception("Shild: failed to write human review")
            return {"status": "unwritable", "ban_id": ban_id}

        who = f"ban {ban_id} ({target.get('nick')} {host}, {network}/{channel})"
        base = {"status": "ok", "ban_id": ban_id, "who": who, "wrong": wrong,
                "host": host, "network": network, "channel": channel}
        if not wrong:
            return dict(base, unban=None, ignored=self._is_ignored(host))

        with self._ignore_list_lock:
            already_ignored = self._is_ignored(host)
            if not already_ignored:
                hosts = self.registryValue("ignoreList")
                self.setRegistryValue("ignoreList", sorted(hosts + [host]))
        lifted = self._lift_pending_unban(network, channel, mask)
        return dict(base, unban=lifted, ignored_already=already_ignored)

    @staticmethod
    def _unban_state(lifted) -> str:
        return {
            True: "unban sent",
            False: "cannot unban right now, retrying every minute",
            None: "no unban was pending",
            "timeout": "unban not attempted in time, still queued for retry",
            "unscheduled": "unban could not be scheduled, still queued for retry",
        }.get(lifted, "unban status unknown, still queued for retry")

    def shildreview(self, irc, msg, args, ban_id, verdict, note):
        """<ban id> <right|wrong> [<note>]

        Records your verdict on a Shild ban, using the [ID: N] from its
        kick message. "wrong" also lifts the ban if it is still pending
        and adds the host to the ignore list (undo with shildunignore).
        Owner-only. Shares _review_ban with the panel's Right/Wrong
        buttons -- one code path, so the two can never drift.
        """
        result = self._review_ban(ban_id, verdict, msg.nick, note)
        status = result["status"]
        if status == "unknown":
            irc.error(f"No Shild ban with ID {ban_id}.")
            return
        if status == "incomplete":
            irc.error(f"The record for ban {ban_id} is incomplete.")
            return
        if status == "unwritable":
            irc.error("Could not save the review; nothing was changed.")
            return
        if status == "already":
            prior = result["prior"]
            irc.error(
                f"Ban {ban_id} already has a verdict "
                f"({prior.get('verdict')} by {prior.get('reviewer')}).")
            return
        who = result["who"]
        if not result["wrong"]:
            extra = (" The host is still on the ignore list (shildunignore)."
                     if result["ignored"] else "")
            irc.reply(f"Recorded {who} as correct.{extra}")
            return
        state = self._unban_state(result["unban"])
        irc.reply(f"Recorded {who} as wrong: {state}; "
                  f"{result['host']} added to the ignore list.")
    shildreview = wrap(shildreview, [
        "owner", "positiveInt", ("literal", ("right", "wrong")), additional("text")])

    def web_review_ban(self, ban_id: int, verdict: str, reviewer: str):
        """WebPanel write-route entry point -- returns
        (ok, flash_code, arg, detail): flash_code is ALWAYS a valid
        plugins/WebPanel/controls.FLASH key (a success code when ok, an
        error code when not), arg the text it interpolates, and detail
        the dict the route hands to the audit log + IRC announcer on
        success (None on failure). Called by plugins/WebPanel/http.py's
        review route on the HTTP thread; `_review_ban` is constructed to
        be safe there (the only irc.state touch goes through
        _lift_pending_unban's main-thread handoff). `verdict` is already
        restricted to "right"/"wrong" by the caller; `reviewer` is the
        panel's authenticated username."""
        result = self._review_ban(ban_id, verdict, reviewer)
        status = result["status"]
        ban_id_s = str(result.get("ban_id", ban_id))
        if status == "unknown":
            return False, "review_unknown", ban_id_s, None
        if status == "incomplete":
            return False, "review_incomplete", ban_id_s, None
        if status == "unwritable":
            return False, "review_unwritable", ban_id_s, None
        if status == "already":
            prior = result["prior"]
            arg = (f"Ban {ban_id_s} already has a verdict "
                   f"({prior.get('verdict')} by {prior.get('reviewer')})")
            return False, "review_already", arg, None
        arg = result["who"]
        detail = {"ban_id": result["ban_id"], "verdict": verdict,
                  "network": result["network"], "channel": result["channel"],
                  "host": result["host"]}
        if not result["wrong"]:
            return True, "review_right", arg, detail
        detail["unban"] = result["unban"]
        if result["unban"] is True:
            return True, "review_wrong_unbanned", arg, detail
        if result["unban"] is False:
            return True, "review_wrong_retry", arg, detail
        if result["unban"] is None:
            return True, "review_wrong_no_unban", arg, detail
        return True, "review_wrong_unban_unknown", arg, detail

    def shildunignore(self, irc, msg, args, target):
        """<nick or host/IP>

        Removes a host from Shild's ignore list. Tries an exact match
        against what's actually stored first (the common case -- copying
        a host straight out of !shildlistignore's output); if that
        doesn't match anything, falls back to resolving <target> as a
        nick the same way !shildignore/!shildcheck do, in case it no
        longer resolves to the same host it was added under.
        """
        # Locked (2026-08-24) -- see shildignore's own comment above /
        # self._ignore_list_lock's comment in __init__.
        with self._ignore_list_lock:
            hosts = self.registryValue("ignoreList")
            matched = [h for h in hosts if h.lower() == target.lower()]
            if not matched:
                resolved = self._resolve_check_target(irc, target)
                if resolved is not None:
                    host = resolved[2]
                    matched = [h for h in hosts if h.lower() == host.lower()]
            if matched:
                remaining = [h for h in hosts if h not in matched]
                self.setRegistryValue("ignoreList", sorted(remaining))
        if not matched:
            irc.error(f"{target} is not on the ignore list.")
            return
        irc.replySuccess()
    shildunignore = wrap(shildunignore, ["owner", "somethingWithoutSpaces"])

    def shildlistignore(self, irc, msg, args):
        """takes no arguments

        Lists every host on Shild's ignore list.
        """
        hosts = self.registryValue("ignoreList")
        irc.reply("ignored hosts: " + (" ".join(sorted(hosts)) if hosts else "(none)"))
    shildlistignore = wrap(shildlistignore, ["owner"])

    # ---- WebPanel write-route entry points (2026-08-24) ----
    #
    # Called by plugins/WebPanel/http.py's _post_ignore via
    # irc.getCallback("Shild") -- never a Python import, this project's
    # standing cross-plugin discipline (see UndernetX's enforcement.py
    # docstring for the original reasoning). Both methods return
    # (ok: bool, flash_code: str) rather than replying directly --
    # flash_code is ALWAYS a valid plugins/WebPanel/controls.FLASH key
    # (a success code when ok, an error code when not), which the caller
    # renders into the redirect's flash banner.

    def web_add_ignore(self, host: str):
        """Deliberately does NOT call _resolve_check_target -- that
        touches live irc.state (ContextStore.identity_for_nick is safe,
        but irc.state.nickToHostmask is not), which plugins/WebPanel/
        http.py's write routes must never do since they run on the HTTP
        server thread, not the main IRC thread (see
        plugins/WebPanel/controls.py's module docstring for the general
        reasoning). Validates host-shape itself instead -- the same
        "contains '.' or ':'" heuristic _resolve_check_target's own step
        3 already uses -- and rejects anything nick-shaped outright,
        pointing at the IRC-only !shildignore for that case (which keeps
        its full nick-resolution behavior, unchanged)."""
        host = (host or "").strip()
        # '/' admits a services cloak (user/aop, libera/staff/x), which has
        # no dot or colon; a plain nick still has none of the three.
        if not host or not ("." in host or ":" in host or "/" in host):
            return False, "ignore_needs_host"
        # Locked -- see self._ignore_list_lock's own comment in __init__
        # for the lost-update race this closes (this method runs on the
        # HTTP thread; shildignore/shildunignore run on the main thread).
        with self._ignore_list_lock:
            if not self._is_ignored(host):
                hosts = self.registryValue("ignoreList")
                self.setRegistryValue("ignoreList", sorted(hosts + [host]))
        return True, "ignore_added"  # already-present is still success, same as shildignore's own reply

    def web_remove_ignore(self, host: str):
        host = (host or "").strip()
        with self._ignore_list_lock:
            hosts = self.registryValue("ignoreList")
            matched = [h for h in hosts if h.lower() == host.lower()]
            if not matched:
                return False, "ignore_not_found"
            remaining = [h for h in hosts if h not in matched]
            self.setRegistryValue("ignoreList", sorted(remaining))
        return True, "ignore_removed"


Class = Shild
