"""Watchdog: reports the bot's own health problems to the operator, once
each, after a grace period -- and never does anything about them. All
the actual rules (grace, once-only, recovery, hourly cap) live in
checks.py so they can be tested without IRC; this file only builds
Snapshots from live irc.state and delivers the resulting lines.

`threaded = False`: the tick must return instantly. Nothing here does
I/O beyond reading irc.state and queueing at most a handful of IRC
lines to the single configured reportTarget.
"""
from __future__ import annotations

import time

from supybot import callbacks, conf, ircmsgs, ircutils, log, registry, schedule, world
from supybot.commands import wrap

from . import checks


class Watchdog(callbacks.Plugin):
    """Health watchdog: observe, report, recover. Never enforces."""

    threaded = False

    def __init__(self, irc):
        self.__parent = super(Watchdog, self)
        self.__parent.__init__(irc)
        self._tracker = checks.Tracker()
        self._tick_name = f"watchdog-tick-{id(self)}"
        schedule.addPeriodicEvent(
            self._tick, self.registryValue("checkIntervalSecs"),
            name=self._tick_name, now=False)

    # ---- snapshot building (the only place irc.state is read) ----

    @staticmethod
    def _connected(irc) -> bool:
        return (irc is not None and bool(irc.afterConnect)
                and not getattr(irc, "zombie", False))

    def _wanted_nick(self, network: str) -> str:
        try:
            return (conf.supybot.networks.get(network).nick()
                    or conf.supybot.nick())
        except registry.NonExistentRegistryEntry:
            return conf.supybot.nick()

    def _channels_for(self, network: str, value: str) -> frozenset:
        """Channel part of every `network/#channel` entry in a
        space-separated registry value, for this network only."""
        out = set()
        for entry in self.registryValue(value):
            net_part, _, channel = entry.partition("/")
            if channel and ircutils.strEqual(net_part, network):
                out.add(channel)
        return frozenset(out)

    def _snapshot(self, network: str) -> checks.Snapshot:
        irc = world.getIrc(network)
        expected = self._channels_for(network, "expectedChannels")
        op_channels = self._channels_for(network, "opChannels")
        wanted = self._wanted_nick(network)
        if irc is None:
            return checks.Snapshot(
                network, False, "", wanted, frozenset(), frozenset(),
                expected, op_channels, False, None)
        joined = frozenset(irc.state.channels)
        opped = frozenset(
            c for c, state in irc.state.channels.items()
            if irc.nick in state.ops)
        undernet = irc.state.supported.get("NETWORK", "") == "UnderNet"
        x_identified = None
        if undernet:
            ux = irc.getCallback("UndernetX")
            if ux is not None:
                identified = getattr(ux, "identified", None)
                x_identified = None if identified is None else bool(identified)
        return checks.Snapshot(
            network, self._connected(irc), irc.nick, wanted,
            joined, opped, expected, op_channels, undernet, x_identified)

    # ---- the periodic check ----

    def _tick(self, now: float = None) -> None:
        now = time.time() if now is None else now
        self._tracker.grace_secs = self.registryValue("graceSecs")
        self._tracker.max_reports_per_hour = self.registryValue(
            "maxReportsPerHour")
        for network in conf.supybot.networks():
            try:
                problems = checks.evaluate(self._snapshot(network))
                update = self._tracker.update(now, network, problems)
            except Exception:
                # One network's failure must never stop the others.
                log.exception("Watchdog: check failed on %s", network)
                continue
            for p in update.reports:
                self._emit(network, p, recovered=False)
            for p in update.recoveries:
                self._emit(network, p, recovered=True)

    def _emit(self, network: str, problem: checks.Problem,
              recovered: bool) -> None:
        if recovered:
            text = f"[watchdog] {network}: recovered: {problem.text}"
        else:
            text = f"[watchdog] {network}: {problem.text}"
        log.info("Watchdog: %s", text)
        target = self.registryValue("reportTarget")
        if not target:
            return
        tnet, _, channel = target.partition("/")
        if not channel:
            return
        irc = world.getIrc(tnet)
        if not self._connected(irc) or channel not in irc.state.channels:
            return
        irc.queueMsg(ircmsgs.privmsg(channel, text))

    # ---- commands / public API ----

    def watchdogstatus(self, irc, msg, args):
        """takes no arguments

        Replies "all healthy" or one line per open problem, with how
        long each has lasted."""
        now = time.time()
        open_problems = self._tracker.open_problems()
        if not open_problems:
            irc.reply("all healthy")
            return
        for network, text, since in open_problems:
            irc.reply(f"{network}: {text} (for {int(now - since)}s)")

    watchdogstatus = wrap(watchdogstatus, ["admin"])

    def status(self):
        """Public, IRC-free view of open problems for e.g. the web
        panel: a list of (network, text, since_epoch) tuples."""
        return self._tracker.open_problems()

    def die(self):
        try:
            schedule.removeEvent(self._tick_name)
        except KeyError:
            pass
        self.__parent.die()


Class = Watchdog
