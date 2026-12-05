"""RaidMode settings. Everything is global and every default is the safe one:
no channels listed means the plugin does nothing, and observe-only means it
only reports what it would do."""
from __future__ import annotations

from supybot import conf, registry


def configure(advanced):
    conf.registerPlugin("RaidMode", True)


RaidMode = conf.registerPlugin("RaidMode")

conf.registerGlobalValue(
    RaidMode, "channels",
    registry.SpaceSeparatedListOfStrings([], """Channels to watch, written
    network/#channel. Empty (the default) means RaidMode does nothing."""))

conf.registerGlobalValue(
    RaidMode, "threshold",
    registry.PositiveInteger(8, """Joins inside windowSecs that count as a
    raid."""))

conf.registerGlobalValue(
    RaidMode, "windowSecs",
    registry.PositiveInteger(20, """Length of the join-counting window in
    seconds."""))

conf.registerGlobalValue(
    RaidMode, "calmSecs",
    registry.PositiveInteger(120, """Seconds without the raid rate being
    reached again before the raid is declared over and the mode is
    removed."""))

conf.registerGlobalValue(
    RaidMode, "observeOnly",
    registry.Boolean(True, """When True (the default) a raid is only reported
    and logged, together with the mode change it WOULD have made. Set False to
    let the bot apply modeOn while a raid lasts. Only ever acts in watched
    channels where the bot holds op."""))

conf.registerGlobalValue(
    RaidMode, "modeOn",
    registry.String("+m", """The channel mode set during a raid: a plus sign
    and one or two letters, such as +m (moderated)."""))

conf.registerGlobalValue(
    RaidMode, "modeOff",
    registry.String("-m", """The mode that undoes modeOn when the raid ends:
    a minus sign and one or two letters. Only sent if this plugin set modeOn
    itself."""))

conf.registerGlobalValue(
    RaidMode, "reportTarget",
    registry.String("", """Where raid start and end lines are said, written
    network/#channel. Empty means log only."""))
