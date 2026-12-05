"""
RaidMode: notices a sudden spike of joins in a channel, says so, and (only
when switched out of observe-only) sets one configured channel mode until
things calm down again. Never kicks or bans; Shild and SpamGuard still judge
each user as before.
"""

import supybot
from supybot import world

__version__ = "1.16"
__author__ = supybot.authors.unknown
__contributors__ = {}
__url__ = "https://github.com/Csurlee/shild"

from . import detector
from . import config
from . import plugin
from importlib import reload

reload(detector)
reload(config)
reload(plugin)

if world.testing:
    from . import test

Class = plugin.Class
configure = config.configure
