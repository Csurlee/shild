"""Pure logic for the panel's dashboard home (2026-12-04). No supybot import.

The bot's live IRC state may only be read on the main thread, so
plugin.py takes a plain-data snapshot there once a minute and the web
thread only ever reads that copy. This module turns a snapshot into the list
of things that need attention.

Snapshot shape (all plain data):
    {"taken_at": epoch, "networks": [{"network": str, "connected": bool,
        "nick": str, "wanted": str,
        "channels": [{"name": str, "opped": bool, "users": int}]}],
     "raids": [(network, channel, since_epoch)],
     "watchdog": [(network, text, since_epoch)]}      # open Watchdog problems
"""
from __future__ import annotations

from typing import List, Optional, Tuple

Alert = Tuple[str, str]   # (level, text); level is "bad", "warn" or "info"

# A snapshot older than this many multiples of the refresh interval is stale.
STALE_FACTOR = 3.0


def alerts(snapshot: Optional[dict], now: float, refresh_secs: float = 60.0) -> List[Alert]:
    """Everything worth a human's attention, worst first. Empty means all clear."""
    if not snapshot:
        return [("warn", "Live status has not been collected yet; reload in a minute.")]
    out: List[Alert] = []
    age = now - float(snapshot.get("taken_at", 0) or 0)
    if age > refresh_secs * STALE_FACTOR:
        out.append(("warn", f"Live status is {int(age)}s old; the bot may be stuck or reloading."))
    for net in snapshot.get("networks", []):
        name = net.get("network", "?")
        if not net.get("connected"):
            out.append(("bad", f"{name}: not connected."))
            continue
        nick, wanted = net.get("nick", ""), net.get("wanted", "")
        if wanted and nick.lower() != wanted.lower():
            out.append(("warn", f"{name}: the bot is on nick {nick}, not {wanted}."))
        unopped = [c["name"] for c in net.get("channels", []) if not c.get("opped")]
        if unopped:
            shown = ", ".join(unopped[:6]) + (f" and {len(unopped) - 6} more" if len(unopped) > 6 else "")
            out.append(("info", f"{name}: not opped in {shown}."))
    for network, channel, since in snapshot.get("raids", []):
        out.append(("bad", f"{network}/{channel}: join spike in progress for "
                           f"{int(max(0, now - since))}s."))
    # The Watchdog plugin's open problems, when it is loaded. Nick and
    # connection problems are already listed above, so they are skipped.
    for network, text, since in snapshot.get("watchdog", []):
        if text.startswith(("nick is", "connection is down")):
            continue
        out.append(("warn", f"{network}: {text} (watchdog, for {int(max(0, now - since))}s)."))
    order = {"bad": 0, "warn": 1, "info": 2}
    out.sort(key=lambda a: order.get(a[0], 3))
    return out
