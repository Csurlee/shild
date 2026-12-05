"""Pure health checks for Watchdog. No supybot import, and every method
takes `now` so tests need no clock.

A Snapshot is plain data about one network; evaluate() turns it into the
list of currently-open Problems. A Tracker then applies the reporting
rules -- grace period, report-once, recovery-only-if-reported, and the
rolling hourly cap with its suppressed-count summary -- per network, so
one network's problems can never delay or hide another's.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Optional

HOUR_SECS = 3600.0


@dataclass(frozen=True)
class Snapshot:
    """Everything evaluate() needs to know about one network, already
    resolved by plugin.py from live irc.state -- nothing here does I/O."""
    network: str
    connected: bool
    nick: str
    wanted_nick: str
    joined: frozenset        # channel names the bot is currently in
    opped: frozenset         # joined channels where the bot holds op
    expected: frozenset      # channels that should be joined (this network only)
    op_channels: frozenset   # channels that should be opped (this network only)
    undernet: bool           # irc.state.supported NETWORK == "UnderNet"
    x_identified: Optional[bool]  # UndernetX.identified; None = not applicable/unknown


@dataclass(frozen=True)
class Problem:
    kind: str    # wrong_nick | disconnected | not_in_channel | not_opped | x_not_logged_in | suppressed
    key: str     # stable identity within the network, e.g. "wrong_nick:libera"
    text: str    # the one human line that gets reported


@dataclass(frozen=True)
class Update:
    reports: tuple = ()      # Problem objects newly crossing into "reported"
    recoveries: tuple = ()   # Problem objects that cleared after being reported


def evaluate(snap: Snapshot) -> list:
    """The problems visible in one snapshot. A disconnected network
    reports only `disconnected` -- channel/nick state is meaningless
    while the connection is down and would just be noise."""
    net = snap.network
    if not snap.connected:
        return [Problem("disconnected", f"disconnected:{net}",
                        "connection is down")]
    out = []
    if (snap.wanted_nick and snap.nick
            and snap.nick.lower() != snap.wanted_nick.lower()):
        out.append(Problem(
            "wrong_nick", f"wrong_nick:{net}",
            f"nick is {snap.nick!r}, configured nick is {snap.wanted_nick!r}"))
    joined_l = {c.lower() for c in snap.joined}
    opped_l = {c.lower() for c in snap.opped}
    expected_l = {c.lower(): c for c in snap.expected}
    op_l = {c.lower(): c for c in snap.op_channels}
    for key in sorted(expected_l):
        if key not in joined_l:
            out.append(Problem(
                "not_in_channel", f"not_in_channel:{net}:{key}",
                f"not in {expected_l[key]}"))
    for key in sorted(op_l):
        if key in joined_l and key not in opped_l:
            out.append(Problem(
                "not_opped", f"not_opped:{net}:{key}",
                f"not opped in {op_l[key]}"))
    if snap.undernet and snap.x_identified is False:
        out.append(Problem(
            "x_not_logged_in", f"x_not_logged_in:{net}",
            "not logged in to X"))
    return out


class _Open:
    __slots__ = ("since", "problem", "reported", "dropped")

    def __init__(self, since: float) -> None:
        self.since = since
        self.problem: Optional[Problem] = None
        self.reported = False
        self.dropped = False  # became reportable while the hourly cap was full


class _Net:
    __slots__ = ("open", "report_times", "suppressed")

    def __init__(self) -> None:
        self.open = {}              # problem key -> _Open
        self.report_times = deque() # epoch times of lines actually sent
        self.suppressed = 0         # lines dropped by the cap since last summary


class Tracker:
    """Applies grace/once-only/recovery/hourly-cap rules. All state is
    per-network (`update` is called once per network per tick), so a
    problem on one network can never delay or hide another's."""

    def __init__(self, grace_secs: float = 120.0,
                 max_reports_per_hour: int = 20) -> None:
        self.grace_secs = float(grace_secs)
        self.max_reports_per_hour = int(max_reports_per_hour)
        self._nets = {}

    def _net(self, network: str) -> _Net:
        return self._nets.setdefault(network, _Net())

    def _prune(self, net: _Net, now: float) -> None:
        cutoff = now - HOUR_SECS
        while net.report_times and net.report_times[0] <= cutoff:
            net.report_times.popleft()

    def _room(self, net: _Net) -> bool:
        return len(net.report_times) < self.max_reports_per_hour

    def update(self, now: float, network: str, problems: list) -> Update:
        net = self._net(network)
        self._prune(net, now)
        current = {p.key: p for p in problems}
        reports, recoveries = [], []

        for key in sorted(current):
            p = current[key]
            st = net.open.get(key)
            if st is None:
                st = net.open[key] = _Open(now)
            st.problem = p
            if st.reported or st.dropped:
                continue
            if now - st.since < self.grace_secs:
                continue
            if self._room(net):
                st.reported = True
                net.report_times.append(now)
                reports.append(p)
            else:
                # Over the hourly cap: the line is dropped for good (never
                # retried, and no recovery later since it was never
                # reported) and only counted toward the summary.
                st.dropped = True
                net.suppressed += 1

        for key in list(net.open):
            if key in current:
                continue
            st = net.open.pop(key)
            if st.reported:
                if self._room(net):
                    net.report_times.append(now)
                    recoveries.append(st.problem)
                else:
                    net.suppressed += 1

        if net.suppressed and self._room(net):
            n = net.suppressed
            net.suppressed = 0
            net.report_times.append(now)
            reports.append(Problem("suppressed", "suppressed",
                                   f"{n} more suppressed"))

        return Update(tuple(reports), tuple(recoveries))

    def open_problems(self) -> list:
        """(network, text, since_epoch) for every problem currently
        present, reported or not -- the data behind watchdogstatus and
        the public status() method."""
        out = []
        for network in sorted(self._nets):
            for st in self._nets[network].open.values():
                if st.problem is not None:
                    out.append((network, st.problem.text, st.since))
        return sorted(out)
