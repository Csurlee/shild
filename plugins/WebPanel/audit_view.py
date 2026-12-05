"""Pure parsing/filtering for /panel/audit -- the panel's own write-action
log (plugins.WebPanel.auditPath, default data/webpanel_actions.jsonl),
one JSON object per line written by audit.AuditLog.record on every
successful /panel/controls/... write, and on every login, logout and
failed login (never the password): {"ts", "action", "actor",
"client_ip", "detail"}. No supybot import.

`recent(path, n)` is deliberately tiny -- a bounded tail read via
logs.tail_lines plus a JSON parse per line -- because the home-page
dashboard reuses it for a "latest panel actions" widget; keep it cheap
enough to call on a request thread. A missing, empty, huge or
half-written (torn final line) log all yield fewer/no rows, never an
exception -- same convention as history.read_rows, since this tails a
live-growing file.

Every field is coerced to plain str/dict on parse so render.py can
html.escape() unconditionally: actor/IP/detail values are whatever text
a write route happened to record, including admin-typed term text, so
they're exactly as untrusted as an IRC nick.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from .logs import tail_lines

# Read bounds for recent() -- deliberately independent of the page-size
# cap (plugins.WebPanel.auditMaxRows, applied later in http.py): the cap
# limits what's RENDERED, this limits what's READ, so a narrow filter
# still sees a useful window rather than only the newest N rows overall.
# n*4 lines (not n) so a few torn/foreign lines can't shrink the window.
_READ_LINE_FACTOR = 4
_MAX_BYTES = 1024 * 1024

# Detail values render as "key=value" pairs; each value is truncated to
# this many characters so one giant detail blob can't blow up the page.
DETAIL_VALUE_MAX = 120


@dataclass
class AuditRow:
    """One normalized audit-log entry. `detail` is the record's raw
    dict (possibly empty); format it for display with format_detail()."""
    ts: float
    action: str
    actor: str
    client_ip: str
    detail: Dict = field(default_factory=dict)


def _loads(line: str):
    try:
        return json.loads(line)
    except (ValueError, TypeError):
        return None


def _str(value) -> str:
    return value if isinstance(value, str) else ""


def parse_line(line: str) -> "Optional[AuditRow]":
    """One webpanel_actions.jsonl line -> AuditRow, or None for
    anything malformed/foreign (not a JSON object, missing/non-numeric
    ts)."""
    rec = _loads(line)
    if not isinstance(rec, dict):
        return None
    ts = rec.get("ts")
    if not isinstance(ts, (int, float)):
        return None
    detail = rec.get("detail")
    return AuditRow(
        ts=float(ts),
        action=_str(rec.get("action")),
        actor=_str(rec.get("actor")),
        client_ip=_str(rec.get("client_ip")),
        detail=detail if isinstance(detail, dict) else {},
    )


def recent(path, n: int) -> List[AuditRow]:
    """The newest `n` parsed rows from the audit log at `path`,
    newest-first by ts. Missing/unreadable file or n <= 0 -> []."""
    if n <= 0:
        return []
    rows = []
    for line in tail_lines(Path(path), n=n * _READ_LINE_FACTOR,
                           max_bytes=_MAX_BYTES):
        row = parse_line(line)
        if row is not None:
            rows.append(row)
    rows.sort(key=lambda r: r.ts, reverse=True)
    return rows[:n]


def filter_rows(rows, *, action: "Optional[str]" = None,
                actor: "Optional[str]" = None,
                days: "Optional[int]" = None,
                now: "Optional[float]" = None) -> List[AuditRow]:
    """Applies the page's filters and returns matches newest-first.
    `action` is an exact match (the dropdown only ever offers values
    actually seen); `actor` is a case-insensitive substring match (it's
    a free-text box, not a dropdown -- a partial username is a
    reasonable thing to search for). `days` <= 0/None means no time
    cutoff. Empty-string filter values are treated as unset."""
    now = time.time() if now is None else now
    cutoff = now - days * 86400 if days else None
    actor_needle = actor.casefold() if actor else None
    out = []
    for r in rows:
        if action and r.action != action:
            continue
        if actor_needle and actor_needle not in r.actor.casefold():
            continue
        if cutoff is not None and r.ts < cutoff:
            continue
        out.append(r)
    out.sort(key=lambda r: r.ts, reverse=True)
    return out


def format_detail(detail) -> str:
    """The record's `detail` dict as readable "key=value key2=value2"
    text for the page's detail column. Non-string values are JSON-
    encoded (true/false/null/numbers/arrays/objects all stay readable);
    each value is truncated to DETAIL_VALUE_MAX chars. Returns "" for
    a missing/empty/non-dict detail. The result is NOT escaped -- the
    caller (render.py) html.escape()s it like every other untrusted
    cell."""
    if not isinstance(detail, dict) or not detail:
        return ""
    parts = []
    for key, value in detail.items():
        if isinstance(value, str):
            text = value
        else:
            try:
                text = json.dumps(value, default=str)
            except (TypeError, ValueError):
                text = str(value)
        if len(text) > DETAIL_VALUE_MAX:
            text = text[:DETAIL_VALUE_MAX] + "..."
        parts.append(f"{key}={text}")
    return " ".join(parts)
