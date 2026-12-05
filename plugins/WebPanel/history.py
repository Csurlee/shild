"""Pure parsing/filtering for /panel/history -- the "what did the bot
actually do" page. No supybot import.

Four existing append-only JSONL logs feed it, all read as a bounded
tail (never whole-file -- see read_rows):

- data/spamguard_actions.jsonl (plugins.SpamGuard.logPath): every matched
  event, tagged with an `outcome`. outcome=="enforced" is the ONLY real
  action (a kban, native op or X-routed -- see the record's `via`);
  every other outcome (killswitch/exempt/ignored-host/not-opped/
  observe-only/outside-window/observed) is a non-action.
- data/enforcement_actions.jsonl (Shild.enforcementLogPath): real
  kick+ban ("kban") actions Shild itself took.
- data/silence_actions.jsonl (Shild.silenceLogPath): real warn-tier
  silences (quiet, or ban-without-kick on ircds with no +q).
- data/shadow_decisions.jsonl (Shild.shadowDataPath): decisions, NOT
  actions -- a `ban`/`warn` verdict here only means the bot *would have*
  acted had the gates (kill switch, op status, observe-only) allowed it.
  These rows are the page's non-action entries, and dedupe_shadow_actions
  drops any that a real enforcement/silence record already covers (same
  network+channel+host within a short window), so a real kban never shows
  up twice -- once as an action and once as a "would have".

Malformed or torn lines (a concurrent writer can leave a partial final
line) parse to None and are skipped silently -- same convention as
stats.tail_records, since this tails live-growing files.
"""
from __future__ import annotations

import json
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, List, Optional

from .logs import tail_lines

# Per-file read bounds for read_rows -- deliberately independent of the
# page-size cap (plugins.WebPanel.historyMaxRows, applied later in
# http.py): the cap limits what's RENDERED, these limit what's READ, so a
# filter like ?channel=#rare still sees a useful window of history rather
# than only the newest N rows overall.
_MAX_LINES_PER_FILE = 5000
_MAX_BYTES_PER_FILE = 1024 * 1024

# How close (seconds) a Shild shadow-decision row and a real
# enforcement/silence record must be -- same network, channel and host --
# to count as the same event for dedupe_shadow_actions. Both timestamps
# are taken within the same _finish() call (shadow write, then enforce),
# so real pairs are sub-second apart; 120s is generous headroom for a
# slow evidence lookup without bridging two genuinely separate events.
_ACTION_MATCH_WINDOW = 120.0

RowParser = Callable[[str], "Optional[Row]"]


@dataclass
class Row:
    """One normalized history entry, regardless of which log it came
    from. `action` is the display phrase for what happened ("kban",
    "quiet", "ban") or would have happened ("would kban", "would warn",
    "allow", "observe only"); `outcome` is the raw tag the filters match
    on (SpamGuard's outcome string verbatim, "enforced" for Shild's real
    action records, the fused action for shadow decisions)."""
    ts: float
    network: str
    channel: str
    nick: str
    host: str
    plugin: str          # "Shild" | "SpamGuard"
    action: str
    detail: str          # kick reason or matched term
    outcome: str
    is_action: bool
    via: str = ""        # "native" | "x" | ""
    ban_id: "Optional[int]" = None  # Shild enforcement [ID: N]; None elsewhere


def review_verdicts(path) -> dict:
    """{ban_id: {"verdict", "reviewer", "note"}} from Shild's
    humanReviewsPath JSONL -- the same file `shildreview` and the
    history page's Right/Wrong buttons write via plugins/Shild's
    _review_ban. Read whole (never tail-bounded): the file is
    human-paced and small, and a verdict for an old ban must still be
    found. Missing/malformed -> whatever parsed, never raises."""
    out = {}
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return out
    for line in lines:
        rec = _loads(line)
        if not isinstance(rec, dict):
            continue
        ban_id = rec.get("ban_id")
        if isinstance(ban_id, int) and not isinstance(ban_id, bool):
            out[ban_id] = {
                "verdict": _str(rec.get("verdict")),
                "reviewer": _str(rec.get("reviewer")),
                "note": _str(rec.get("note")),
            }
    return out


# A mark on a Shild "allow" decision lives in the same human reviews file as
# the ban verdicts, with ban_id None, so scripts/reviews_to_training.py picks
# it up and review_verdicts / the scoreboard (ban IDs only) ignore it.
ALLOW_REVIEW_KIND = "allow_review"
ALLOW_VERDICTS = ("allow", "warn", "ban")


def is_allow_row(row: "Row") -> bool:
    """A Shild decision to let someone in -- the rows that can be marked."""
    return (row.plugin == "Shild" and not row.is_action and bool(row.host)
            and row.outcome == "allow" and row.action == "allow")


def row_key(network: str, channel: str, host: str, ts: float) -> str:
    return f"{network}|{channel}|{host}|{float(ts)!r}"


def allow_review_record(row: "Row", verdict: str, reviewer: str,
                        now: float) -> dict:
    return {
        "ts": now, "target_ts": row.ts, "ban_id": None,
        "kind": ALLOW_REVIEW_KIND, "network": row.network,
        "channel": row.channel, "nick": row.nick, "host": row.host,
        "verdict": verdict, "original_fused_action": "allow",
        "reviewer": reviewer, "note": "",
    }


def allow_reviews(path) -> dict:
    """{row_key: verdict} for marked allow decisions; the latest mark wins."""
    out = {}
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return out
    for line in lines:
        rec = _loads(line)
        if not isinstance(rec, dict) or rec.get("kind") != ALLOW_REVIEW_KIND:
            continue
        ts = rec.get("target_ts")
        verdict = rec.get("verdict")
        if not isinstance(ts, (int, float)) or verdict not in ALLOW_VERDICTS:
            continue
        out[row_key(_str(rec.get("network")), _str(rec.get("channel")),
                    _str(rec.get("host")), ts)] = verdict
    return out


def sort_by_id(rows: Iterable["Row"]) -> List["Row"]:
    """Rows with a ban ID first, highest ID first; the rest newest first."""
    return sorted(rows, reverse=True, key=lambda r: (
        r.ban_id is not None, r.ban_id or 0, r.ts))


def _loads(line: str):
    try:
        return json.loads(line)
    except (ValueError, TypeError):
        return None


def _str(value) -> str:
    return value if isinstance(value, str) else ""


def _target(rec: dict):
    target = rec.get("target")
    return target if isinstance(target, dict) else {}


def parse_spamguard_line(line: str) -> "Optional[Row]":
    """One data/spamguard_actions.jsonl line -> Row, or None for
    anything malformed/foreign (wrong shape, missing ts/network/channel)."""
    rec = _loads(line)
    if not isinstance(rec, dict):
        return None
    ts = rec.get("ts")
    network = _str(rec.get("network"))
    channel = _str(rec.get("channel"))
    if not isinstance(ts, (int, float)) or not network or not channel:
        return None
    target = _target(rec)
    outcome = _str(rec.get("outcome"))
    is_action = outcome == "enforced"
    if is_action:
        action = "kban"
    elif outcome == "observed":
        # QUIT/PART reason matches are permanently observe-only by
        # design (the user is already gone) -- "would kban" would lie.
        action = "observe only"
    elif outcome == "ignored-host":
        action = "ignored"        # host is on SpamGuard's ignore list
    elif outcome == "host-watch":
        action = "watching"       # known bad host joined; observation only
    else:
        action = "would kban"
    term = rec.get("term")
    field = _str(rec.get("field"))
    detail = _str(term)
    if field and detail:
        detail = f"{field}: {detail}"
    elif field:
        detail = field
    return Row(
        ts=float(ts), network=network, channel=channel,
        nick=_str(target.get("nick")), host=_str(target.get("host")),
        plugin="SpamGuard", action=action, detail=detail,
        outcome=outcome, is_action=is_action, via=_str(rec.get("via")),
    )


def parse_shild_line(line: str) -> "Optional[Row]":
    """One line from ANY of Shild's three JSONL logs -> Row, dispatched
    on the record's `source` field. Shadow decisions ("limnoria-shadow")
    are never actions; enforcement ("limnoria-shild-enforcement") and
    silence ("limnoria-shild-silence") records always are. Anything else
    -- observed moderation, devin advice, unknown/future sources -- is
    not this page's data and parses to None."""
    rec = _loads(line)
    if not isinstance(rec, dict):
        return None
    ts = rec.get("ts")
    network = _str(rec.get("network"))
    channel = _str(rec.get("channel"))
    if not isinstance(ts, (int, float)) or not network or not channel:
        return None
    source = rec.get("source")
    if source == "limnoria-shadow":
        # Shadow records carry nick/host at TOP level (build_record's
        # shape) -- unlike the action logs' target{nick,ident,host}.
        nick = _str(rec.get("nick"))
        host = _str(rec.get("host"))
    else:
        target = _target(rec)
        nick = _str(target.get("nick"))
        host = _str(target.get("host"))
    base = dict(ts=float(ts), network=network, channel=channel,
                nick=nick, host=host, plugin="Shild")

    if source == "limnoria-shadow":
        fused = rec.get("fused")
        fused = fused if isinstance(fused, dict) else {}
        fused_action = _str(fused.get("action"))
        would_have = bool(rec.get("would_have_acted"))
        # label_quality="ignored" marks the shildignore bypass -- a
        # stronger statement than a bare "allow" for filter purposes.
        outcome = "ignored" if rec.get("label_quality") == "ignored" else fused_action
        action = f"would {fused_action}" if would_have and fused_action else fused_action
        return Row(action=action or "?", detail=_str(fused.get("reason")),
                   outcome=outcome, is_action=False, **base)
    if source == "limnoria-shild-enforcement":
        ban_id = rec.get("id")
        return Row(action="kban", detail=_str(rec.get("reason")),
                   outcome="enforced", is_action=True,
                   via=_str(rec.get("via")),
                   ban_id=ban_id if isinstance(ban_id, int)
                   and not isinstance(ban_id, bool) else None, **base)
    if source == "limnoria-shild-silence":
        mode_char = _str(rec.get("mode_char"))
        return Row(action="quiet" if mode_char == "q" else "ban",
                   detail=_str(rec.get("reason")),
                   outcome="enforced", is_action=True, **base)
    return None


def read_rows(path, parser: RowParser,
              max_lines: int = _MAX_LINES_PER_FILE,
              max_bytes: int = _MAX_BYTES_PER_FILE) -> List[Row]:
    """Bounded tail-read of one JSONL log -> parsed Rows, oldest-first
    within the window. Missing/unreadable file or a parser that rejects
    every line both yield [], never raise."""
    rows = []
    for line in tail_lines(Path(path), n=max_lines, max_bytes=max_bytes):
        row = parser(line)
        if row is not None:
            rows.append(row)
    return rows


def dedupe_shadow_actions(rows: Iterable[Row]) -> List[Row]:
    """Drops Shild shadow-decision rows already represented by a real
    enforcement/silence record -- same network+channel+host within
    _ACTION_MATCH_WINDOW seconds. Without this, every real Shild kban
    would appear twice on the page (once as the action, once as the
    "would have" decision that caused it) whenever non-actions are
    included. Order of the input is preserved."""
    rows = list(rows)
    actions = [r for r in rows if r.is_action and r.plugin == "Shild"]
    if not actions:
        return rows
    out = []
    for r in rows:
        if r.is_action or r.plugin != "Shild":
            out.append(r)
            continue
        covered = any(
            a.network == r.network and a.channel == r.channel
            and a.host == r.host and abs(a.ts - r.ts) <= _ACTION_MATCH_WINDOW
            for a in actions
        )
        if not covered:
            out.append(r)
    return out


# The history page's filter fields, in the order its GET form sends them.
FILTER_FIELDS = ("id", "network", "channel", "plugin", "outcome", "days",
                 "include")


def return_filters(query: str) -> dict:
    """The filters to return to after a history-page action, read from the
    form's "back" field. Only known field names survive, so the value can
    narrow the list but never change where the redirect goes."""
    return {k: v for k, v in urllib.parse.parse_qsl(query or "")
            if k in FILTER_FIELDS and v}


def filter_rows(rows: Iterable[Row], *, network: "Optional[str]" = None,
                channel: "Optional[str]" = None, plugin: "Optional[str]" = None,
                outcome: "Optional[str]" = None, days: "Optional[int]" = None,
                include_non_actions: bool = True,
                ban_id: "Optional[int]" = None,
                now: "Optional[float]" = None) -> List[Row]:
    """Applies the page's filters and returns matches newest-first.
    `days` <= 0/None means no time cutoff. Empty-string filter values
    are treated as unset (the form submits "" for "(all)")."""
    now = time.time() if now is None else now
    cutoff = now - days * 86400 if days else None
    out = []
    for r in rows:
        if not include_non_actions and not r.is_action:
            continue
        if ban_id is not None and r.ban_id != ban_id:
            continue
        if network and r.network != network:
            continue
        if channel and r.channel != channel:
            continue
        if plugin and r.plugin != plugin:
            continue
        if outcome and r.outcome != outcome:
            continue
        if cutoff is not None and r.ts < cutoff:
            continue
        out.append(r)
    out.sort(key=lambda r: r.ts, reverse=True)
    return out
