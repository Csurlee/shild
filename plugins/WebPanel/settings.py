"""Pure allowlist + validators for /panel/settings -- the settings
editor added 2026-12-04. No supybot import -- unit-testable with plain
pytest, same discipline as controls.py/history.py.

**The write surface IS this allowlist, exactly like controls.py's
GLOBAL_SWITCHES.** `SETTINGS` below is the complete, hardcoded,
exhaustive set of registry paths any WebPanel settings write is ever
allowed to touch -- and every entry is a GLOBAL value only (the
per-channel peek/warm machinery in controls.py exists precisely because
per-channel access is the dangerous case; nothing here goes near it).
There is no code path anywhere that accepts an arbitrary registry key
from a request: the POST route takes an allowlist `key` id, looks it up
in `_SETTINGS_BY_KEY`, and only ever writes the path that id was
hardcoded to. Passwords, tokens, API keys, file paths, and anything
`registry.Private`-adjacent are simply absent from the table -- they
can't be reached because they were never listed, and the page only ever
renders entries from this table, so they can't be displayed either.

**Validation runs in two layers, deliberately.** Each Setting's
`validator` is a STRICT pre-check (bools accept only "true"/"false",
ints must parse and be in range, lists are space-split with every entry
matching the network/#channel shape, strings must match their pattern)
so a bad request gets a clean flash and changes nothing. Only AFTER
that does the write go through the registry node's OWN `.set()` parsing
(node.set(canonical)) -- the same parser `@config` uses -- so a stored
value is always one the plugin itself would accept, never a raw string
we trusted ourselves to have checked correctly.

**"Loaded" is the caller's job, not this module's.** Whether a plugin is
actually running lives in supybot.world (irc.getCallback), which this
module deliberately doesn't import; http.py passes the answer in. What
this module owns is everything that can be decided without IRC state:
the table, the validators, canonicalization, and value formatting for
display/audit.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Optional

# A "network/#channel" entry: network name (libera, undernet, a test
# network name -- same loose shape ircutils/network names take), a
# literal "/", then a channel starting with # or &. No whitespace, no
# second "/" -- a ban-mask-shaped or path-shaped string can never pass.
_NETCHAN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[#&][^/\s]+$")
_MAX_LIST_ENTRIES = 50
_MAX_ENTRY_LEN = 100
_MAX_INT = 10 ** 9  # sanity ceiling -- no allowlisted int is anywhere
                    # near this; it only stops "99999999999999999999"
                    # from being stored as a meaningless giant.


def _validate_bool(raw: Optional[str]) -> Optional[str]:
    """Only the literal words true/false (any case, surrounding
    whitespace tolerated) -- deliberately NARROWER than
    controls.parse_bool, which also accepts 1/yes/on/no/off for the
    one-click toggle forms. A free-text settings field gets the strict
    spelling so there's exactly one way to write each value."""
    if raw is None:
        return None
    v = raw.strip().lower()
    if v in ("true", "false"):
        return v
    return None


def _validate_positive_int(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    s = raw.strip()
    if not re.fullmatch(r"[+-]?\d+", s):
        return None
    try:
        n = int(s)
    except ValueError:
        return None
    if n <= 0 or n > _MAX_INT:
        return None
    return str(n)


def _validate_nonnegative_int(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    s = raw.strip()
    if not re.fullmatch(r"[+-]?\d+", s):
        return None
    try:
        n = int(s)
    except ValueError:
        return None
    if n < 0 or n > _MAX_INT:
        return None
    return str(n)


def _validate_channels(raw: Optional[str]) -> Optional[str]:
    """Space-separated network/#channel entries -> canonical
    space-joined string ("" for an empty list, which legitimately clears
    the setting). Every entry must match _NETCHAN_RE, <=100 chars, and
    the whole list <=50 entries."""
    if raw is None:
        return None
    entries = raw.split()
    if len(entries) > _MAX_LIST_ENTRIES:
        return None
    for e in entries:
        if len(e) > _MAX_ENTRY_LEN or not _NETCHAN_RE.match(e):
            return None
    return " ".join(entries)


def _validate_target(raw: Optional[str]) -> Optional[str]:
    """A single network/#channel, or empty (empty is meaningful: several
    of these settings use "" for log-only/no-target)."""
    if raw is None:
        return None
    s = raw.strip()
    if s == "":
        return ""
    if len(s) > _MAX_ENTRY_LEN or not _NETCHAN_RE.match(s):
        return None
    return s


def _mode_validator(pattern: "re.Pattern[str]") -> Callable[[Optional[str]], Optional[str]]:
    def validate(raw: Optional[str]) -> Optional[str]:
        if raw is None:
            return None
        s = raw.strip()
        if pattern.fullmatch(s):
            return s
        return None
    return validate


_MODE_ON_RE = re.compile(r"\+[A-Za-z]{1,2}")
_MODE_OFF_RE = re.compile(r"-[A-Za-z]{1,2}")


@dataclass(frozen=True)
class Setting:
    """One allowlisted, globally-scoped registry value the settings page
    may display and (when writeEnabled is on) change.

    key:       the allowlist id the POST route accepts -- NEVER a
               registry path; an unknown key is rejected before anything
               else happens.
    plugin:    the Limnoria plugin group name under conf.supybot.plugins.
    path:      tuple of group/value names BELOW that plugin group --
               always global values, resolved by walking .get() exactly
               like http.py's _resolve_toggle_node.
    label:     human name shown on the page.
    kind:      "bool" | "int" | "channels" | "target" | "mode_on" |
               "mode_off" -- drives display formatting and which
               validator applies (the `validator` field holds the actual
               function; kind is for the renderer/audit helpers).
    validator: raw form string -> canonical string the registry node's
               own .set() will parse, or None to reject the request.
    risky:     the CANONICAL new value that requires the "I understand"
               confirmation checkbox, or None if no value of this
               setting is risky. For bools that's "true"/"false"; only
               bool-kind settings use this today (enabling SpamGuard's
               auto-reban, disabling RaidMode's observe-only).
    note:      optional extra line shown under the help text (e.g.
               "applies after reload").
    """
    key: str
    plugin: str
    path: "tuple[str, ...]"
    label: str
    kind: str
    validator: Callable[[Optional[str]], Optional[str]]
    risky: "Optional[str]" = None
    note: str = ""
    # For channel lists where REMOVING an entry is the dangerous direction
    # (observe-only lists: a removed channel gets real enforcement again).
    risky_on_removal: bool = False


_RELOAD_NOTE = "Applies after @reload of the plugin (or a bot restart)."

SETTINGS: "tuple[Setting, ...]" = (
    # ---- SpamGuard ----
    Setting(
        key="spamguard_observe_only_channels",
        plugin="SpamGuard",
        path=("protection", "observeOnlyChannels"),
        label="SpamGuard observe-only channels",
        kind="channels",
        validator=_validate_channels,
        risky_on_removal=True,
    ),
    Setting(
        key="spamguard_host_ban_watch",
        plugin="SpamGuard",
        path=("hostBanWatchEnabled",),
        label="SpamGuard host-ban watch",
        kind="bool",
        validator=_validate_bool,
    ),
    Setting(
        key="spamguard_host_ban_auto_reban",
        plugin="SpamGuard",
        path=("hostBanAutoRebanEnabled",),
        label="SpamGuard host-ban auto-reban",
        kind="bool",
        validator=_validate_bool,
        risky="true",
    ),
    Setting(
        key="spamguard_host_ban_retention_days",
        plugin="SpamGuard",
        path=("hostBanRetentionDays",),
        label="SpamGuard host-ban retention (days)",
        kind="int",
        validator=_validate_positive_int,
    ),
    Setting(
        key="spamguard_relay_repeat_suppress_secs",
        plugin="SpamGuard",
        path=("relayRepeatSuppressSecs",),
        label="SpamGuard relay repeat suppression (secs)",
        kind="int",
        validator=_validate_nonnegative_int,
    ),
    Setting(
        key="spamguard_exempt_registered",
        plugin="SpamGuard",
        path=("exemptRegistered",),
        label="SpamGuard exempt registered users",
        kind="bool",
        validator=_validate_bool,
        risky="false",
    ),
    # ---- Shild ----
    Setting(
        key="shild_observe_only_channels",
        plugin="Shild",
        path=("protection", "observeOnlyChannels"),
        label="Shild observe-only channels",
        kind="channels",
        validator=_validate_channels,
        risky_on_removal=True,
    ),
    # ---- UndernetX ----
    Setting(
        key="undernetx_nick_regain_enabled",
        plugin="UndernetX",
        path=("nick", "regainEnabled"),
        label="UndernetX nick regain",
        kind="bool",
        validator=_validate_bool,
    ),
    Setting(
        key="undernetx_nick_regain_interval_secs",
        plugin="UndernetX",
        path=("nick", "regainIntervalSecs"),
        label="UndernetX nick regain interval (secs)",
        kind="int",
        validator=_validate_positive_int,
        note=_RELOAD_NOTE,
    ),
    # ---- RaidMode ----
    Setting(
        key="raidmode_channels",
        plugin="RaidMode",
        path=("channels",),
        label="RaidMode watched channels",
        kind="channels",
        validator=_validate_channels,
    ),
    Setting(
        key="raidmode_threshold",
        plugin="RaidMode",
        path=("threshold",),
        label="RaidMode join threshold",
        kind="int",
        validator=_validate_positive_int,
        note=_RELOAD_NOTE,
    ),
    Setting(
        key="raidmode_window_secs",
        plugin="RaidMode",
        path=("windowSecs",),
        label="RaidMode join window (secs)",
        kind="int",
        validator=_validate_positive_int,
        note=_RELOAD_NOTE,
    ),
    Setting(
        key="raidmode_calm_secs",
        plugin="RaidMode",
        path=("calmSecs",),
        label="RaidMode calm period (secs)",
        kind="int",
        validator=_validate_positive_int,
        note=_RELOAD_NOTE,
    ),
    Setting(
        key="raidmode_observe_only",
        plugin="RaidMode",
        path=("observeOnly",),
        label="RaidMode observe-only",
        kind="bool",
        validator=_validate_bool,
        # Turning observe-only OFF is what lets RaidMode apply real
        # channel modes during a raid -- the enforcement-arming
        # direction, same polarity reasoning as controls.py's
        # dangerous_value.
        risky="false",
    ),
    Setting(
        key="raidmode_mode_on",
        plugin="RaidMode",
        path=("modeOn",),
        label="RaidMode mode during raid",
        kind="mode_on",
        validator=_mode_validator(_MODE_ON_RE),
    ),
    Setting(
        key="raidmode_mode_off",
        plugin="RaidMode",
        path=("modeOff",),
        label="RaidMode mode after raid",
        kind="mode_off",
        validator=_mode_validator(_MODE_OFF_RE),
    ),
    Setting(
        key="raidmode_report_target",
        plugin="RaidMode",
        path=("reportTarget",),
        label="RaidMode report target",
        kind="target",
        validator=_validate_target,
    ),
    # ---- Watchdog ----
    Setting(
        key="watchdog_check_interval_secs",
        plugin="Watchdog",
        path=("checkIntervalSecs",),
        label="Watchdog check interval (secs)",
        kind="int",
        validator=_validate_positive_int,
    ),
    Setting(
        key="watchdog_grace_secs",
        plugin="Watchdog",
        path=("graceSecs",),
        label="Watchdog grace period (secs)",
        kind="int",
        validator=_validate_positive_int,
    ),
    Setting(
        key="watchdog_max_reports_per_hour",
        plugin="Watchdog",
        path=("maxReportsPerHour",),
        label="Watchdog max reports per hour",
        kind="int",
        validator=_validate_positive_int,
    ),
    Setting(
        key="watchdog_expected_channels",
        plugin="Watchdog",
        path=("expectedChannels",),
        label="Watchdog expected channels",
        kind="channels",
        validator=_validate_channels,
    ),
    Setting(
        key="watchdog_op_channels",
        plugin="Watchdog",
        path=("opChannels",),
        label="Watchdog op-expected channels",
        kind="channels",
        validator=_validate_channels,
    ),
    Setting(
        key="watchdog_report_target",
        plugin="Watchdog",
        path=("reportTarget",),
        label="Watchdog report target",
        kind="target",
        validator=_validate_target,
    ),
    # ---- WebPanel ----
    Setting(
        key="webpanel_history_max_rows",
        plugin="WebPanel",
        path=("historyMaxRows",),
        label="WebPanel history page size",
        kind="int",
        validator=_validate_positive_int,
    ),
)

_SETTINGS_BY_KEY = {s.key: s for s in SETTINGS}


def setting_by_key(key: str) -> "Optional[Setting]":
    return _SETTINGS_BY_KEY.get(key)


def plugins_in_order() -> "tuple[str, ...]":
    """Plugin group names in SETTINGS order, deduplicated -- the section
    order /panel/settings renders in."""
    seen = []
    for s in SETTINGS:
        if s.plugin not in seen:
            seen.append(s.plugin)
    return tuple(seen)


def resolve_node(plugins_group, plugin: str, path: "tuple[str, ...]"):
    """Walks a FIXED, hardcoded path from conf.supybot.plugins.<plugin>
    down to the target registry node -- same shape as http.py's
    _resolve_toggle_node, but returns None instead of raising when any
    hop is missing (an unregistered plugin/path must render as "not
    loaded", never 500 the page). Safe from the HTTP thread: every hop
    names a permanently-registered group/value and `.get()` on these
    nodes never creates a child (global values aren't supplyDefault --
    see controls.py's module docstring for the node-creation hazard
    this avoids by construction)."""
    try:
        node = getattr(plugins_group, plugin, None)
        if node is None:
            return None
        for part in path:
            node = node.get(part)
        return node
    except (AttributeError, KeyError, TypeError):
        return None


def needs_confirmation(setting: Setting, canonical: str, current=None) -> bool:
    """True when this validated new value is the setting's risky
    direction -- the POST route refuses it without confirm=1."""
    if setting.risky is not None and canonical == setting.risky:
        return True
    if setting.risky_on_removal:
        wanted = {e.lower() for e in canonical.split()}
        return any(str(e).lower() not in wanted for e in (current or []))
    return False


def canonical_current(kind: str, value) -> str:
    """The form's prefilled `value` for the CURRENT registry value, in
    exactly the canonical spelling the validator accepts -- so an
    untouched form always round-trips cleanly."""
    if kind == "bool":
        return "true" if value else "false"
    if kind == "channels":
        return " ".join(str(v) for v in (value or []))
    if value is None:
        return ""
    return str(value)


def display_value(kind: str, value) -> str:
    """Human-readable current/default for the page. Never returns
    anything but plain text -- render.py escapes it regardless."""
    if kind == "bool":
        return "on" if value else "off"
    if kind == "channels":
        items = [str(v) for v in (value or [])]
        return " ".join(items) if items else "(empty)"
    if value is None or value == "":
        return "(empty)"
    return str(value)


def audit_value(kind: str, value):
    """JSON-safe old/new value for the audit record -- lists become
    plain lists (a SpaceSeparatedSetOfStrings node returns a set,
    which json.dumps can't serialize), everything else passes through."""
    if kind == "channels":
        return sorted(str(v) for v in (value or []))
    if kind == "bool":
        return bool(value)
    return value
