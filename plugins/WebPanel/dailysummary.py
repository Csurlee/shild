"""Pure logic for WebPanel's once-a-day per-network IRC summary (2026-12-04):
which records count toward "joins evaluated / warnings / bans / problems",
the per-network rollup, and the one-or-two-line "[daily] ..." message text.
No supybot import -- unit-testable with plain unittest, same discipline as
announce.py/history.py.

**What feeds this**: plugin.py's daily-summary worker thread (NEVER the
main IRC thread -- shadow_decisions.jsonl alone is >100 MB, see
stats.py's module docstring for why a full-file scan must stay off it)
streams each of the four append-only JSONL logs through iter_records()
once a day and feeds every parsed record to collect(), which routes on
the record's own `source` field -- the same discrimination
history.parse_shild_line uses:

- "limnoria-shadow" (shadow_decisions.jsonl): event_type "join"/"message"
  are the "evaluated" counts; a fused.source=="degraded" or
  label_quality=="unusable" row is a degraded decision (a "problem").
- "limnoria-spamguard" (spamguard_actions.jsonl): outcome=="enforced" is
  a real SpamGuard ban; outcome=="not-opped" means a match WANTED to act
  but the bot held no op -- the one SpamGuard non-action worth reporting
  as a problem (every other non-enforced outcome is a deliberate gate:
  killswitch/exempt/ignored-host/observe-only/outside-window/observed).
- "limnoria-shild-enforcement" (enforcement_actions.jsonl): a real
  Shild kick+ban, `via` native or X-routed -- both count as Shild bans.
- "limnoria-shild-silence" (silence_actions.jsonl): a real warn-tier
  quiet/ban -- counted as "warnings".

Any other source (e.g. limnoria-observed-moderation, which this feature
deliberately never reads) is ignored. Records are filtered to the last
`window_secs` by their own `ts`; the logs are append-ordered so a record
older than the cutoff can never follow one inside it in practice, but
collect() filters every record regardless rather than trusting order.

**Hard limits, same discipline as announce.py**: the finished lines are
capped at MAX_LINE chars, every interpolated value passes through
_clean (control characters/newlines stripped), and no record field that
could carry user content (nick, host, term text, kick reason) is ever
read here -- the summary is counts only.
"""
from __future__ import annotations

import json
import os
import time

# One line per network is the norm; the problems note is the optional
# second. Same 350-char cap as announce.MAX_LINE -- well under the 512-byte
# IRC line limit after PRIVMSG framing.
MAX_LINE = 350

# The summary always covers the trailing 24 hours ("the last 24 hours"
# per the feature spec), server-local -- matching the deployment's
# existing "timestamps are read in the server's local timezone"
# convention (see scripts/daily_data_summary.py's heatmap comment).
WINDOW_SECS = 24 * 3600

_SHADOW = "limnoria-shadow"
_SPAMGUARD = "limnoria-spamguard"
_SHILD_ENFORCEMENT = "limnoria-shild-enforcement"
_SHILD_SILENCE = "limnoria-shild-silence"


def _clean(value) -> str:
    """Same rule as announce._clean: strip every control character so a
    crafted value can never break the single-line format."""
    return "".join(
        ch for ch in str(value)
        if not (ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F)
    )


def _cap(line: str) -> str:
    return line[:MAX_LINE]


def _empty() -> dict:
    return {"joins": 0, "messages": 0, "warnings": 0,
            "shild_bans": 0, "spamguard_bans": 0,
            "degraded": 0, "not_opped": 0}


def iter_records(path: str):
    """Streams a JSONL file line by line, yielding each parsed dict.
    Malformed/torn lines (a concurrent writer can leave a partial final
    line) are skipped silently -- same convention as stats.tail_records.
    Raises OSError if the file itself can't be opened/read; callers
    classify missing-vs-unreadable before calling (collect() does)."""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue
            if isinstance(rec, dict):
                yield rec


def _add_record(stats: dict, rec: dict, cutoff: float) -> None:
    """Folds one parsed record into the per-network rollup. Records
    outside the window, missing a usable ts/network, or carrying a
    source this feature doesn't cover are ignored."""
    ts = rec.get("ts")
    if not isinstance(ts, (int, float)) or isinstance(ts, bool) or ts < cutoff:
        return
    network = rec.get("network")
    if not isinstance(network, str) or not network:
        return
    s = stats.setdefault(network, _empty())
    source = rec.get("source")

    if source == _SHADOW:
        event_type = rec.get("event_type")
        if event_type == "join":
            s["joins"] += 1
        elif event_type == "message":
            s["messages"] += 1
        fused = rec.get("fused")
        fused = fused if isinstance(fused, dict) else {}
        if (fused.get("source") == "degraded"
                or rec.get("label_quality") == "unusable"):
            s["degraded"] += 1
    elif source == _SPAMGUARD:
        outcome = rec.get("outcome")
        if outcome == "enforced":
            s["spamguard_bans"] += 1
        elif outcome == "not-opped":
            s["not_opped"] += 1
    elif source == _SHILD_ENFORCEMENT:
        s["shild_bans"] += 1
    elif source == _SHILD_SILENCE:
        s["warnings"] += 1


def collect(paths, now: "float | None" = None,
            window_secs: float = WINDOW_SECS):
    """Reads each existing file in `paths` (missing files contribute
    nothing and are NOT errors -- a log that was never written just means
    no data) and returns (stats, errors):

    - stats: {network: counts-dict} for every network seen in-window.
    - errors: human-readable strings for files that EXIST but couldn't
      be read/parsed -- appended to each network's problems line, since
      an unreadable log degrades every network's numbers equally.

    `paths` may mix all four log kinds freely: every record self-routes
    on its `source` field, so order and duplication don't matter. This
    is the function meant to run on the daily worker THREAD, never the
    main IRC loop."""
    now = time.time() if now is None else now
    cutoff = now - window_secs
    stats: dict = {}
    errors: list = []
    for path in paths:
        if not path or not os.path.exists(path):
            continue
        try:
            for rec in iter_records(path):
                _add_record(stats, rec, cutoff)
        except Exception:  # noqa: BLE001 - one bad file must not lose the others
            errors.append(f"could not read {path}")
    return stats, errors


def _plural(n: int, singular: str, plural: "str | None" = None) -> str:
    word = singular if n == 1 else (plural or singular + "s")
    return f"{n:,} {word}"


def message_for(network: str, stats: "dict | None",
                errors=()) -> "list[str]":
    """The 1-2 line "[daily] ..." summary for ONE network. `stats` is a
    collect() counts-dict (or None/empty for a network with no records --
    which still gets its one-line "quiet" message, per spec). `errors`
    is collect()'s unreadable-file list, appended to the optional second
    "note" line together with the degraded/not-opped problem counts.
    Every interpolated value is _cleaned and each line capped at
    MAX_LINE."""
    s = stats or _empty()
    joins = s.get("joins", 0)
    messages = s.get("messages", 0)
    evaluated = _plural(joins, "join")
    if messages:
        evaluated += " + " + _plural(messages, "message")
    evaluated += " evaluated"

    actions = []
    warnings = s.get("warnings", 0)
    shild_bans = s.get("shild_bans", 0)
    spamguard_bans = s.get("spamguard_bans", 0)
    if warnings:
        actions.append(_plural(warnings, "warning"))
    if shild_bans:
        actions.append(_plural(shild_bans, "Shild ban", "Shild bans"))
    if spamguard_bans:
        actions.append(_plural(spamguard_bans, "SpamGuard ban", "SpamGuard bans"))

    net = _clean(network)
    if actions:
        line1 = (f"[daily] {net} last 24h: {evaluated}, "
                 + ", ".join(actions) + ".")
    else:
        line1 = (f"[daily] {net} last 24h: quiet -- {evaluated}, "
                 "no warnings or bans.")
    lines = [_cap(_clean(line1))]

    notes = []
    degraded = s.get("degraded", 0)
    not_opped = s.get("not_opped", 0)
    if degraded:
        notes.append(_plural(degraded, "degraded decision", "degraded decisions"))
    if not_opped:
        notes.append(_plural(not_opped, "SpamGuard match not opped",
                             "SpamGuard matches not opped"))
    notes.extend(str(e) for e in errors)
    if notes:
        lines.append(_cap(_clean("[daily] note: " + "; ".join(notes) + ".")))
    return lines
