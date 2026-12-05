"""What a SpamGuard term WOULD have hit, replayed over ChannelLogger's own
daily log files (2026-12-04). Pure: no supybot import, reads files only.

Lets an operator test a term before adding it: "how many people and
messages from the last N days would this have caught?" A term that hits
dozens of regulars is a bad term, and finding that out before it bans
anyone is the point.

What the logs contain decides what can be previewed:
  - join lines carry nick, ident and host;
  - message lines carry the nick and the text only (no ident or host);
  - realnames are not logged at all, so a realname term cannot be previewed.

Matching reuses matcher.compile_term, so a preview matches exactly the way
the live term would (case-insensitive substring, or a regex for a pattern).
Work is bounded by a time budget and a line cap so a huge log directory or
a slow regex cannot tie up the panel.
"""
from __future__ import annotations

import datetime
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional

from . import matcher

_JOIN_RE = re.compile(r"^(\S+)  \*\*\* (\S+) <([^!>]+)!([^@>]+)@([^>]+)> has joined")
_MSG_RE = re.compile(r"^(\S+)  <([^>]+)> (.*)$")
_FILE_DATE_RE = re.compile(r"\.(\d{4}-\d{2}-\d{2})\.log$")

# Categories whose matching target the logs can supply.
SUPPORTED = ("word", "pattern", "nick", "ident", "black")


@dataclass
class Event:
    ts: str
    kind: str          # "join" or "msg"
    nick: str
    ident: str = ""
    host: str = ""
    text: str = ""


@dataclass
class Result:
    supported: bool = True
    note: str = ""
    days: int = 7
    files: int = 0
    lines: int = 0
    matches: int = 0
    people: int = 0
    truncated: bool = False
    samples: list = field(default_factory=list)


def parse_line(line: str) -> Optional[Event]:
    """One ChannelLogger line to an Event, or None for anything else
    (modes, parts, quits, actions, malformed lines)."""
    m = _JOIN_RE.match(line)
    if m:
        return Event(ts=m.group(1), kind="join", nick=m.group(3),
                     ident=m.group(4), host=m.group(5))
    m = _MSG_RE.match(line)
    if m:
        return Event(ts=m.group(1), kind="msg", nick=m.group(2), text=m.group(3))
    return None


def _targets(category: str, ev: Event) -> list:
    """(field, text) pairs the term is tested against for this event,
    mirroring what the live matcher tests per category."""
    if category in ("word", "pattern"):
        return [("text", ev.text)] if ev.kind == "msg" else []
    if category == "nick":
        return [("nick", ev.nick)]
    if category == "ident":
        return [("ident", ev.ident)] if ev.kind == "join" else []
    if category == "black":
        out = [("nick", ev.nick)]
        if ev.kind == "join":
            out.append(("host", ev.host))
        return out
    return []


def _log_files(root: Path, cutoff: datetime.date) -> Iterator[tuple]:
    """(network, channel, path) for every daily log on or after `cutoff`."""
    if not root.is_dir():
        return
    for net_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        for chan_dir in sorted(p for p in net_dir.iterdir() if p.is_dir()):
            for path in sorted(chan_dir.glob("*.log")):
                m = _FILE_DATE_RE.search(path.name)
                if not m:
                    continue
                try:
                    day = datetime.date.fromisoformat(m.group(1))
                except ValueError:
                    continue
                if day >= cutoff:
                    yield net_dir.name, chan_dir.name, path


def preview(category: str, text: str, root, *, days: int = 7,
            today: Optional[datetime.date] = None, limit: int = 20,
            max_lines: int = 2_000_000, budget_secs: float = 5.0) -> Result:
    days = max(1, min(int(days), 60))
    result = Result(days=days)
    text = (text or "").strip()
    if category not in SUPPORTED:
        result.supported = False
        result.note = ("Realname terms can't be previewed: the channel logs do not "
                       "record realnames." if category == "realname"
                       else f"Unknown category: {category}")
        return result
    if not text:
        result.supported = False
        result.note = "Enter the term text to preview."
        return result
    is_pattern = category == "pattern"
    if is_pattern and matcher.looks_catastrophically_backtracking(text):
        result.supported = False
        result.note = "That pattern looks like it could hang the bot (nested repeats); not previewed."
        return result
    regex = matcher.compile_term(text, is_pattern=is_pattern)
    if regex is None:
        result.supported = False
        result.note = "That pattern is not a valid regular expression."
        return result

    today = today or datetime.date.today()
    cutoff = today - datetime.timedelta(days=days - 1)
    deadline = time.monotonic() + budget_secs
    people: set = set()

    for network, channel, path in _log_files(Path(root), cutoff):
        result.files += 1
        try:
            handle = open(path, "r", encoding="utf-8", errors="replace")
        except OSError:
            continue
        with handle:
            for line in handle:
                result.lines += 1
                if result.lines > max_lines or (
                        result.lines % 2000 == 0 and time.monotonic() > deadline):
                    result.truncated = True
                    break
                ev = parse_line(line.rstrip("\n"))
                if ev is None:
                    continue
                for fld, target in _targets(category, ev):
                    if target and regex.search(target):
                        result.matches += 1
                        people.add((network, ev.nick.lower()))
                        if len(result.samples) < limit:
                            result.samples.append({
                                "ts": ev.ts, "network": network, "channel": channel,
                                "nick": ev.nick, "field": fld,
                                "text": (ev.text or target)[:160],
                            })
                        break
        if result.truncated:
            break
    result.people = len(people)
    return result
