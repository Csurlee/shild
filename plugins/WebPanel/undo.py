"""Pure helpers for the history page's Undo (2026-12-04). No supybot import.

Undo lifts a ban the bot set. It runs on the bot's main thread (the panel's
HTTP thread never touches IRC state, see plugin.py), so these helpers only
decide WHAT to unban from plain data.
"""
from __future__ import annotations

import fnmatch
from typing import Iterable, List

_MAX_MASKS = 5
_CHANNEL_PREFIXES = ("#", "&", "+", "!")


def valid_target(network: str, channel: str, host: str) -> bool:
    """Shape check for the three form fields. Every one is attacker-reachable
    text, so refuse anything that is not plainly a network name, a channel
    and a host."""
    if not network or len(network) > 64 or any(c.isspace() for c in network):
        return False
    if (not channel or len(channel) > 50 or channel[0] not in _CHANNEL_PREFIXES
            or any(c.isspace() or ord(c) < 32 or c == "," for c in channel)):
        return False
    if not host or len(host) > 253 or any(c.isspace() or ord(c) < 32 for c in host):
        return False
    return True


def select_ban_masks(bans: Iterable[str], host: str, limit: int = _MAX_MASKS) -> List[str]:
    """The ban masks in `bans` that were set against `host`: the mask's host
    part equals the host, or is a wildcard that covers it (*.example.net).
    A mask whose host part is nothing but wildcards (*!*@*) is never
    selected: lifting it would unban far more than this host. At most
    `limit` masks, sorted for a stable order."""
    wanted = host.lower()
    out = []
    for mask in bans:
        if "@" not in mask:
            continue
        host_part = mask.rsplit("@", 1)[1].lower()
        if not host_part or set(host_part) <= {"*", "?", "."}:
            continue
        if host_part == wanted or fnmatch.fnmatchcase(wanted, host_part):
            out.append(mask)
    return sorted(out)[:limit]
