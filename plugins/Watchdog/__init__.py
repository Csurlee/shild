"""
Watchdog: checks the bot's own health once a minute -- connection up,
right nick, expected channels joined, op where expected, X login on
Undernet -- and tells the operator once when something breaks and once
when it recovers. It never acts on any problem itself: no kicks, no
bans, no mode changes, and it only ever speaks in reportTarget (or the
log when that is empty).
"""

import supybot
from supybot import world

__version__ = "1.19"
__author__ = supybot.authors.unknown
__contributors__ = {}
__url__ = "https://github.com/Csurlee/shild"

from . import checks
from . import config
from . import plugin
from importlib import reload

reload(checks)
reload(config)
reload(plugin)

if world.testing:
    from . import test

Class = plugin.Class
configure = config.configure
