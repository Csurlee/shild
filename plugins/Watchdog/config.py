"""Watchdog settings. Everything is global and every default is the
safe one: empty channel lists mean only the always-on checks
(disconnected / wrong nick / X login) can ever produce a line, an empty
reportTarget means log-only, and the hourly cap plus grace period keep
report volume low even when everything is on fire."""
from __future__ import annotations

from supybot import conf, registry


def configure(advanced):
    conf.registerPlugin("Watchdog", True)


Watchdog = conf.registerPlugin("Watchdog")

conf.registerGlobalValue(
    Watchdog, "checkIntervalSecs",
    registry.PositiveInteger(60, """How often, in seconds, the health
    checks run."""))

conf.registerGlobalValue(
    Watchdog, "graceSecs",
    registry.PositiveInteger(120, """How long a problem must persist,
    in seconds, before it is reported -- so a normal reconnect stays
    silent."""))

conf.registerGlobalValue(
    Watchdog, "maxReportsPerHour",
    registry.PositiveInteger(20, """At most this many report lines per
    network per rolling hour; extras are dropped and summarised in a
    single "N more suppressed" line once the window frees up."""))

conf.registerGlobalValue(
    Watchdog, "expectedChannels",
    registry.SpaceSeparatedListOfStrings([], """Channels the bot should
    be joined to, written network/#channel. Empty (the default) means no
    join checks."""))

conf.registerGlobalValue(
    Watchdog, "opChannels",
    registry.SpaceSeparatedListOfStrings([], """Channels the bot should
    hold op in, written network/#channel. A listed channel that is
    joined but not opped is reported. Empty means no op checks."""))

conf.registerGlobalValue(
    Watchdog, "reportTarget",
    registry.String("", """Where report and recovery lines are said,
    written network/#channel. Empty (the default) means log only --
    nothing is ever sent to IRC."""))
