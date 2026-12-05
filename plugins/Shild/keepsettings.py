"""Stops Limnoria from silently dropping saved per-network settings.

Limnoria only creates the object for a per-network value when something
reads it, and it saves only the objects that exist. A value that nothing
read since the bot started (such as the back channel of a quiet network) was
therefore missing from the next save and gone after the next restart.

A flusher that runs before Limnoria's own config writer creates every value
found in the loaded config file, for every plugin, so all of them are saved.
"""
from __future__ import annotations

import supybot.conf as conf
import supybot.log as log
import supybot.registry as registry
import supybot.world as world


def load_saved_values() -> None:
    """Create the registry object for every entry of the loaded config file.
    Entries of plugins that are not loaded are left alone."""
    for key in list(registry._cache.keys()):
        parts = registry.split(key)
        if parts[0].lower() != "supybot":
            continue
        node = conf.supybot
        try:
            for part in parts[1:]:
                node = node.get(part)
        except registry.NonExistentRegistryEntry:
            continue
        except Exception as e:
            log.warning("Shild: cannot keep saved setting %s: %s", key, e)


def install() -> None:
    """Put the flusher in front of the config writer, once. It stays after a
    plugin unload: Shild is unloaded before the final save on shutdown, and
    that save needs it too."""
    world.flushers[:] = [f for f in world.flushers
                         if getattr(f, "__name__", "") != load_saved_values.__name__]
    world.flushers.insert(0, load_saved_values)
