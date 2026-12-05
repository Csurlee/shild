"""Pure detection rules for SpamGuard's probation watcher (2026-12-05,
ISA ISC-42/43).

When Shild lets a joiner in but doubts them, it calls
SpamGuard.probation_add(); for probation.minutes afterwards, that user's
channel messages are checked here for the four watch-only signals the
feature spec names: a link, a #channel advert, a mass highlight, and
fast repeats. A hit is logged and relayed as "[probation] would act:
..." -- probation NEVER kicks, bans, silences or ignores anyone; every
exclusion (voice+/op capability/registered/ignored host, and Shild's own
trust/ignore/degraded filtering before it ever calls probation_add) is
applied by the caller, this module only decides WHAT a message looks
like.

Pure (no supybot import, same convention as heuristics.py/matcher.py):
plugin.py holds all mutable state (the probation table and the repeat
tracker's per-key message history).

Threshold choices, deliberately conservative starting points since
there is no corpus measurement backing them yet (same honesty as
config.py's own comments on groupFloodMessageLimit/repeatCharsMinRun):

- links: explicit markers only -- http(s)://, www., or a bare domain
  under a common TLD. Deliberately NOT every dotted token: "e.g.",
  "U.S.", version numbers and the like must not read as links.
- channel adverts: a #channel reference to a DIFFERENT channel than the
  one the message was sent in, plus an invitation keyword -- a bare
  "#otherchan" mention in conversation is not an advert.
- mass highlight: reuses heuristics.highlighted_nick_count with the
  existing global hilightNickLimit/hilightMinNickLen values (same
  detector as the opt-in hilight heuristic, but unconditional for
  probationers -- probation exists precisely because these users are
  already suspect).
- fast repeats: the SAME normalized message text FAST_REPEAT_LIMIT or
  more times within FAST_REPEAT_WINDOW_SECS. "Repeats" means repeats of
  one text, not the flood heuristic's any-message rate -- a probationer
  chatting normally is not spam.
"""
from __future__ import annotations

import re

from . import heuristics

# --- links -------------------------------------------------------------

_LINK_RE = re.compile(r"(?:https?://|www\.)\S+", re.IGNORECASE)
# Bare domains need a real TLD to count -- keeps "e.g.", "v1.2", "U.S."
# and ordinary dotted chatter out. IRC spam overwhelmingly uses either
# an explicit scheme/www or one of these.
_BARE_DOMAIN_RE = re.compile(
    r"\b[\w-]+\.(?:com|net|org|info|biz|xyz|top|club|site|online|store|"
    r"tech|io|co|me|tv|ru|cn|tk|ml|ga|cf|gq|pw|cc|su)\b",
    re.IGNORECASE,
)

# --- channel adverts ----------------------------------------------------

_CHANNEL_REF_RE = re.compile(r"#([A-Za-z][A-Za-z0-9_-]{0,31})")
_ADVERT_RE = re.compile(
    r"\b(?:join|joins|joined|come|visit|check\s?out|hmu|msg\s+me)\b",
    re.IGNORECASE,
)

# --- fast repeats --------------------------------------------------------

FAST_REPEAT_LIMIT = 3
FAST_REPEAT_WINDOW_SECS = 10.0


def has_link(text: str) -> bool:
    """True when `text` carries a link a spam bot would drop: an
    explicit http(s):// or www. URL, or a bare domain under a common
    TLD."""
    return bool(_LINK_RE.search(text) or _BARE_DOMAIN_RE.search(text))


def is_channel_advert(text: str, channel: str) -> bool:
    """True when `text` points at a #channel OTHER than `channel` and
    reads like an invitation (join/come/visit/check out/hmu/msg me).
    Refs to the channel the message was sent in never count -- "this
    #channel rocks, join the fun" is not an advert for elsewhere."""
    current = channel.lstrip("#").lower()
    for match in _CHANNEL_REF_RE.finditer(text):
        if match.group(1).lower() != current and _ADVERT_RE.search(text):
            return True
    return False


def _normalize(text: str) -> str:
    return " ".join(text.lower().split())


class FastRepeats:
    """Per-key rolling count of identical normalized message texts.

    `count(key, text, now)` records the message and returns how many
    times THIS exact normalized text has been seen from `key` within
    FAST_REPEAT_WINDOW_SECS (including this one). The caller compares
    against FAST_REPEAT_LIMIT. Mutable state lives here (plugin.py owns
    the instance); the counting rule itself is the pure part under
    test.
    """

    def __init__(self, limit: int = FAST_REPEAT_LIMIT,
                 window_secs: float = FAST_REPEAT_WINDOW_SECS):
        self.limit = limit
        self.window_secs = window_secs
        self._seen: dict[object, list[tuple[float, str]]] = {}

    def count(self, key, text: str, now: float) -> int:
        norm = _normalize(text)
        if not norm:
            return 0
        entries = [(t, x) for t, x in self._seen.get(key, [])
                   if now - t <= self.window_secs]
        entries.append((now, norm))
        self._seen[key] = entries
        return sum(1 for _, x in entries if x == norm)

    def prune(self, now: float) -> None:
        """Drops keys whose every entry has aged out, so the table can't
        grow unboundedly with one-off probationers."""
        stale = [k for k, entries in self._seen.items()
                 if not entries or now - entries[-1][0] > self.window_secs]
        for k in stale:
            self._seen.pop(k, None)


def message_reasons(text: str, *, channel: str, channel_nicks,
                    exclude_nick: str, hilight_limit: int,
                    hilight_min_len: int) -> list:
    """The probation signals a single message trips, as short reason
    strings for the log/relay line ("link", "channel advert",
    "mass highlight"). `channel_nicks` is the channel's current user
    set (any iterable of nicks; None/empty disables the highlight
    check). Fast repeats are NOT here -- they need cross-message state,
    see FastRepeats."""
    reasons = []
    if has_link(text):
        reasons.append("link")
    if is_channel_advert(text, channel):
        reasons.append("channel advert")
    if channel_nicks:
        count = heuristics.highlighted_nick_count(
            text, channel_nicks, exclude_nick, hilight_min_len)
        if count >= hilight_limit:
            reasons.append(f"mass highlight ({count} nicks)")
    return reasons
