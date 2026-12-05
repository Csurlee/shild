"""RaidMode: reports a join spike per watched channel and, only when
observeOnly is off and the bot has op, sets one configured mode until the
spike has been calm for calmSecs. See detector.py for the counting rules.

`threaded = False`: doJoin must return instantly on every network. Nothing
here does I/O beyond queueing IRC lines.
"""
from __future__ import annotations

import re
import time

from supybot import callbacks, ircmsgs, ircutils, log, schedule, world
from supybot.commands import wrap

from . import detector

_MODE_ON = re.compile(r"^\+[A-Za-z]{1,2}$")
_MODE_OFF = re.compile(r"^-[A-Za-z]{1,2}$")
_TICK_SECS = 30


class RaidMode(callbacks.Plugin):
    """Join-spike detection with an optional, reversible channel mode."""

    threaded = False

    def __init__(self, irc):
        self.__parent = super(RaidMode, self)
        self.__parent.__init__(irc)
        self._detector = self._new_detector()
        # Keys for which THIS plugin set the mode, so only those get undone.
        self._applied: set = set()
        self._tick_name = f"raidmode-tick-{id(self)}"
        schedule.addPeriodicEvent(
            self._tick, _TICK_SECS, name=self._tick_name, now=False)

    # ---- helpers ----

    def _new_detector(self) -> detector.RaidDetector:
        return detector.RaidDetector(
            self.registryValue("threshold"), self.registryValue("windowSecs"),
            self.registryValue("calmSecs"))

    def _watched(self, network: str, channel: str) -> bool:
        wanted = ircutils.toLower(f"{network}/{channel}")
        return any(ircutils.toLower(e) == wanted
                   for e in self.registryValue("channels"))

    @staticmethod
    def _key(network: str, channel: str) -> tuple:
        return (network, ircutils.toLower(channel))

    @staticmethod
    def _opped(irc, channel: str) -> bool:
        state = irc.state.channels.get(channel)
        return state is not None and irc.nick in state.ops

    def _say(self, text: str) -> None:
        log.info("RaidMode: %s", text)
        target = self.registryValue("reportTarget")
        network, _, channel = target.partition("/")
        if not channel:
            return
        irc = world.getIrc(network)
        if irc is None or channel not in irc.state.channels:
            return
        irc.queueMsg(ircmsgs.privmsg(channel, f"[raidmode] {text}"))

    def _live_irc(self, network: str):
        return world.getIrc(network)

    # ---- events ----

    def doJoin(self, irc, msg):
        channel = msg.channel
        if channel is None or msg.nick == irc.nick:
            return
        if not self._watched(irc.network, channel):
            return
        t = self._detector.record_join(self._key(irc.network, channel), time.time())
        if t is not None:
            self._handle(irc, channel, t)

    def _tick(self, now: float = None) -> None:
        now = time.time() if now is None else now
        for t in self._detector.tick(now):
            network, channel = t.key
            irc = self._live_irc(network)
            if irc is None:
                self._applied.discard(t.key)
                continue
            self._handle(irc, channel, t)

    def _handle(self, irc, channel: str, t: detector.Transition) -> None:
        where = f"{irc.network}/{channel}"
        on, off = self.registryValue("modeOn"), self.registryValue("modeOff")
        observe = self.registryValue("observeOnly")
        if t.kind == "start":
            line = (f"{where}: join spike, {t.joins} joins within "
                    f"{self.registryValue('windowSecs')}s.")
            if not _MODE_ON.match(on):
                self._say(line + " modeOn is not a valid mode, nothing set.")
            elif observe:
                self._say(line + f" Observe-only: would set {on}.")
            elif not self._opped(irc, channel):
                self._say(line + f" Not opped, cannot set {on}.")
            else:
                irc.sendMsg(ircmsgs.mode(channel, on))
                self._applied.add(t.key)
                self._say(line + f" Set {on}.")
        elif t.kind == "end":
            line = (f"{where}: calm again after {int(t.duration)}s.")
            if t.key in self._applied:
                self._applied.discard(t.key)
                if _MODE_OFF.match(off) and self._opped(irc, channel):
                    irc.sendMsg(ircmsgs.mode(channel, off))
                    line += f" Set {off}."
                else:
                    line += f" Could not set {off}; remove it by hand."
            self._say(line)

    # ---- commands ----

    def raidmodestatus(self, irc, msg, args):
        """takes no arguments

        Lists the watched channels that are in a raid right now."""
        active = self._detector.active()
        if not active:
            irc.reply("no raids in progress")
            return
        now = time.time()
        irc.reply("; ".join(
            f"{net}/{chan} for {int(now - since)}s"
            f"{' (mode set)' if key in self._applied else ''}"
            for key, since in sorted(active.items())
            for net, chan in [key]))

    raidmodestatus = wrap(raidmodestatus, ["admin"])

    def die(self):
        try:
            schedule.removeEvent(self._tick_name)
        except KeyError:
            pass
        self.__parent.die()


Class = RaidMode
