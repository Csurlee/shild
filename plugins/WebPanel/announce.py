"""Pure logic for WebPanel's IRC change announcements (2026-12-04): which
networks a panel write concerns, the one-line "[panel] ..." message text,
value sanitising, and the per-minute rate limit. No supybot import --
unit-testable with plain unittest, same discipline as controls.py/
settings.py/audit.py.

**What feeds this**: http.py's single `_record_audit` helper hands every
successful write's (action, actor, detail) here via plugin.py's
request_announce -> schedule.addEvent -> _run_announce path. The `detail`
dict is the SAME dict the audit log records, minus the `text` key
(request_announce strips it before the main thread ever sees it -- a
SpamGuard term's text is spam content and must never be repeated into a
channel; the message carries only its category and id instead).

**Network routing** (`networks_for`): returns None for "global" -- every
connected network's report channel gets the line -- or a tuple of the
specific networks the change concerns. A per-channel toggle or history
undo is that channel's network; a settings write whose value is a
channel list or a network/#channel target resolves to the networks of
the entries that were added or removed (one network -> just it, several
-> each, nothing identifiable -> global, same as everything else:
kill switches, ignore lists, terms, host-ban removal, scalar settings).

**Hard limits, enforced here not by convention**: every interpolated
value passes through `_clean` (control characters and newlines stripped)
and the finished line is capped at MAX_LINE chars; the client IP is
never part of `detail` in the first place (it's an audit.record()
argument, not a detail key) so it can never appear; term text never
reaches this module (see above). RateLimiter admits at most
ANNOUNCE_LIMIT sends per ANNOUNCE_WINDOW_SECS and collapses the rest
into one "N more panel changes" line per window.
"""
from __future__ import annotations

from collections import deque
from typing import Optional

from . import controls, settings

# The finished "[panel] ..." line is hard-capped here -- well under the
# 512-byte IRC line limit even after PRIVMSG framing, and short enough
# that a pathological registry value can't turn an announcement into a
# channel flood of its own.
MAX_LINE = 350

# Rate limit: at most this many announcements per window; further ones
# are summarised into a single "N more panel changes" line (see
# RateLimiter.admit's return contract and summary_message below).
ANNOUNCE_LIMIT = 10
ANNOUNCE_WINDOW_SECS = 60.0

# detail["changed"] entries (plugins/WebPanel/http.py's ignore routes)
# are plugin keys, mapped to the display names the examples use.
_IGNORE_TARGET_LABELS = {"shild": "Shild", "spamguard": "SpamGuard"}


def _clean(value) -> str:
    """Strips every control character (C0, DEL and C1 -- newlines
    included) from a value before it is interpolated into a message.
    Applied to EVERY piece of request- or registry-influenced text that
    can reach the line, so a crafted value can never break out of the
    single-line format or smuggle terminal/IRC control sequences."""
    return "".join(
        ch for ch in str(value)
        if not (ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F)
    )


def _cap(line: str) -> str:
    return line[:MAX_LINE]


def _entry_network(entry) -> "Optional[str]":
    """The network half of a 'network/#channel' entry, or None when the
    value doesn't have that shape (legacy/hand-edited registry data is
    possible -- the settings validators only constrain NEW writes)."""
    if not isinstance(entry, str):
        return None
    entry = entry.strip()
    if "/" not in entry:
        return None
    network = entry.split("/", 1)[0].strip()
    return network or None


def _channels_diff_networks(old, new) -> "Optional[tuple[str, ...]]":
    """Networks of the channel-list entries present in exactly one of
    old/new (case-insensitive compare -- channel names are
    case-insensitive on IRC, and a casing-only rewrite isn't a real
    change worth announcing per-network)."""
    def keyed(values):
        if isinstance(values, str):
            values = values.split()
        out = {}
        for v in values or []:
            s = str(v)
            out.setdefault(s.lower(), s)
        return out

    old_map, new_map = keyed(old), keyed(new)
    changed = ([new_map[k] for k in new_map if k not in old_map]
               + [old_map[k] for k in old_map if k not in new_map])
    networks = {_entry_network(e) for e in changed}
    networks.discard(None)
    return tuple(sorted(networks)) if networks else None


def _target_networks(old, new) -> "Optional[tuple[str, ...]]":
    """A 'target'-kind setting is a single network/#channel (or empty).
    The 'entries added or removed' are the old and new values themselves
    -- but only when they actually differ; re-writing the same target
    identifies no network, which falls through to global like every
    other unidentifiable case."""
    if str(old or "") == str(new or ""):
        return None
    networks = set()
    for value in (old, new):
        net = _entry_network(value)
        if net:
            networks.add(net)
    return tuple(sorted(networks)) if networks else None


def networks_for(action: str, detail: "Optional[dict]") -> "Optional[tuple[str, ...]]":
    """Which networks a change concerns: None means GLOBAL (announce in
    every connected network's report channel); a tuple names the
    specific networks. See the module docstring for the routing rules --
    anything this function can't identify confidently is global, never
    silently dropped."""
    detail = detail or {}
    if action == "channel_toggle_set":
        network = detail.get("network")
        return (str(network),) if network else None
    if action in ("history_undo", "history_review", "devin_review",
                  "allow_review"):
        network = detail.get("network")
        return (str(network),) if network else None
    if action == "settings_set":
        setting = settings.setting_by_key(detail.get("key") or "")
        if setting is None:
            return None
        if setting.kind == "channels":
            return _channels_diff_networks(detail.get("old"), detail.get("new"))
        if setting.kind == "target":
            return _target_networks(detail.get("old"), detail.get("new"))
    return None


def _bool_word(value) -> str:
    return "ON" if value else "OFF"


def _setting_value_text(kind: str, value) -> str:
    if kind == "bool":
        return "on" if value else "off"
    if kind == "channels":
        values = value.split() if isinstance(value, str) else (value or [])
        items = [_clean(v) for v in values]
        return " ".join(items) if items else "(empty)"
    if value is None or value == "":
        return "(empty)"
    return _clean(value)


def _ignore_targets_text(detail: dict) -> str:
    changed = detail.get("changed") or []
    labels = [_IGNORE_TARGET_LABELS.get(str(n), _clean(n)) for n in changed]
    labels = [l for l in labels if l]
    if not labels:
        # changed is always populated on a recorded write; the target
        # field is the fallback for a hand-built/legacy detail dict.
        target = str(detail.get("target") or "")
        labels = {
            "both": ["Shild", "SpamGuard"],
            "shild": ["Shild"],
            "spamguard": ["SpamGuard"],
        }.get(target, [_clean(target)] if target else [])
    if len(labels) == 2:
        return f"{labels[0]} and {labels[1]}"
    return ", ".join(labels) if labels else "unknown target"


def message_for(action: str, actor: str, detail: "Optional[dict]") -> "Optional[str]":
    """The one-line announcement for a recorded write, or None when
    there is genuinely nothing to say. Every interpolated value is
    `_clean`ed and the finished line is capped at MAX_LINE. Unknown
    actions still get a generic line (the write DID happen -- silence
    would be worse than a vague message), naming only the action id,
    never any detail payload."""
    detail = detail or {}
    who = _clean(actor) or "?"

    # Saving a setting with the value it already has changes nothing.
    if (action == "settings_set" and "old" in detail
            and detail.get("old") == detail.get("new")):
        return None

    if action == "killswitch_set":
        switch = controls.global_switch_by_key(detail.get("key") or "")
        label = _clean(switch.label) if switch is not None else _clean(detail.get("key"))
        line = f"{who} turned {label} {_bool_word(detail.get('value'))}"
    elif action == "channel_toggle_set":
        toggle = controls.channel_toggle_by_key(detail.get("key") or "")
        label = _clean(toggle.label) if toggle is not None else _clean(detail.get("key"))
        where = _clean(f"{detail.get('network', '')}/{detail.get('channel', '')}")
        state = "on" if detail.get("value") else "off"
        line = f"{who} set {label} {state} in {where}"
    elif action in ("ignore_add", "ignore_remove"):
        verb = "added" if action == "ignore_add" else "removed"
        line = (f"{who} {verb} ignore host {_clean(detail.get('host'))} "
                f"({_ignore_targets_text(detail)})")
    elif action == "term_added":
        category = _clean(detail.get("category") or "term")
        term_id = detail.get("term_id")
        suffix = f" [id:{_clean(term_id)}]" if term_id is not None else ""
        if detail.get("duplicate"):
            line = f"{who} re-submitted SpamGuard {category} term{suffix} (already present)"
        else:
            line = f"{who} added SpamGuard {category} term{suffix}"
    elif action == "term_removed":
        term_id = detail.get("term_id")
        suffix = f" [id:{_clean(term_id)}]" if term_id is not None else ""
        category = detail.get("category")
        cat_text = f"{_clean(category)} " if category else ""
        line = f"{who} removed SpamGuard {cat_text}term{suffix}"
    elif action == "history_undo":
        where = _clean(f"{detail.get('network', '')}/{detail.get('channel', '')}")
        line = f"{who} requested unban of {_clean(detail.get('host'))} in {where}"
    elif action == "history_review":
        # detail["verdict"] is the button pressed ("right"/"wrong"), not
        # the stored record's "ban"/"allow" -- keep it that simple here.
        if "unban" not in detail:
            suffix = ""  # a "right" verdict never attempts an unban
        elif detail["unban"] is True:
            suffix = ", unban sent"
        elif detail["unban"] is False:
            suffix = ", unban queued for retry"
        elif detail["unban"] is None:
            suffix = ", no unban pending"
        else:
            suffix = ", unban status unknown"
        line = (f"{who} marked Shild ban {_clean(detail.get('ban_id'))} "
                f"{_clean(detail.get('verdict'))}{suffix}")
    elif action == "devin_review":
        line = (f"{who} marked the right call on {_clean(detail.get('host'))}: "
                f"{_clean(detail.get('verdict'))}")
    elif action == "allow_review":
        line = (f"{who} marked an allowed join of {_clean(detail.get('host'))}: "
                f"right call {_clean(detail.get('verdict'))}")
    elif action == "hostban_removed":
        line = f"{who} removed SpamGuard host-ban record for {_clean(detail.get('host'))}"
    elif action == "settings_set":
        setting = settings.setting_by_key(detail.get("key") or "")
        label = _clean(setting.label) if setting is not None else _clean(detail.get("key"))
        kind = setting.kind if setting is not None else ""
        old_text = _setting_value_text(kind, detail.get("old"))
        new_text = _setting_value_text(kind, detail.get("new"))
        line = f"{who} set {label}: {old_text} -> {new_text}"
    else:
        line = f"{who} made a panel change ({_clean(action)})"

    return _cap(f"[panel] {line}")


def summary_message(count: int) -> str:
    """The single line that replaces announcements dropped by the rate
    limit -- '[panel] N more panel changes'."""
    noun = "change" if count == 1 else "changes"
    return f"[panel] {count} more panel {noun}"


class RateLimiter:
    """Fixed-window limiter for announcements: at most `limit` 'send'
    verdicts per `window_secs`; everything beyond that accumulates into
    `_suppressed` and is reported ONCE, as a summary_message(count), the
    first time a later admit() finds room in a fresh window again.

    admit(now) -> (verdict, flush_count):
      - ("send", 0): deliver the message normally.
      - ("send", n>0): deliver the summary line FIRST, then the message
        (the backlog from the previous saturated window is now reportable).
      - ("suppress", 0): drop the message; it joins the suppressed count.

    `now` is injected (time.time() at the call site) so tests never sleep.
    """

    def __init__(self, limit: int = ANNOUNCE_LIMIT,
                 window_secs: float = ANNOUNCE_WINDOW_SECS):
        self.limit = limit
        self.window_secs = window_secs
        self._sent: "deque[float]" = deque()
        self._suppressed = 0

    def admit(self, now: float):
        cutoff = now - self.window_secs
        while self._sent and self._sent[0] <= cutoff:
            self._sent.popleft()
        flush = 0
        if self._suppressed and len(self._sent) < self.limit:
            flush = self._suppressed
            self._suppressed = 0
        if len(self._sent) < self.limit:
            self._sent.append(now)
            return "send", flush
        self._suppressed += 1
        return "suppress", 0

    def take_suppressed(self) -> int:
        """Returns and clears the suppressed backlog. admit()'s lazy
        flush only fires when a LATER change arrives after the window
        rolls -- a burst after which nothing else ever changes would
        never report its tail at all. plugin.py's scheduled end-of-window
        flush calls this so the summary line goes out even then."""
        count = self._suppressed
        self._suppressed = 0
        return count
