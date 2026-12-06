"""The read-only Telegram commands (ISA F17 / ISC-46, ISC-47).

Pure: no supybot import and no IRC state. plugin.py hands in a status dict
and a newest-first iterable of logged join records; this only formats them.
Nothing here can change or send anything.
"""
from __future__ import annotations

import json
import re
import time

LAST_COUNT = 5
_MARKS = {"ban": "🔴 BAN", "warn": "🟡 WARN", "allow": "🟢 ALLOW"}


def mark(action) -> str:
    """A decision as a colored dot and word (Telegram has no text color)."""
    return _MARKS.get(str(action), f"⚪ {action}")


HELP = ("Commands (read-only):\n"
        "/status - bot, channels, banning\n"
        "/last - the newest join decisions\n"
        "/check <nick> - that nick's newest join\n"
        "/pending - send unanswered alerts again\n"
        "/pause [30m|2h|1d] - no alerts for a while (none: until /resume)\n"
        "/resume - alerts on again\n"
        "/quiet 23:00-07:00 - no alerts in that daily window (server time); /quiet off")


PAUSE_MAX = 30 * 24 * 3600


def parse_duration(text: str):
    """"30m", "2h", "1d" or a bare number of minutes -> seconds, or None."""
    m = re.fullmatch(r"(\d{1,4})\s*([mhd]?)", text.strip().lower())
    if not m or int(m.group(1)) == 0:
        return None
    seconds = int(m.group(1)) * {"": 60, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    return seconds if seconds <= PAUSE_MAX else None


def parse_quiet(text: str):
    """"23:00-07:00" -> (start, end) in minutes after midnight, or None."""
    m = re.fullmatch(r"(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})", text.strip())
    if not m:
        return None
    h1, m1, h2, m2 = (int(g) for g in m.groups())
    if h1 > 23 or h2 > 23 or m1 > 59 or m2 > 59:
        return None
    start, end = h1 * 60 + m1, h2 * 60 + m2
    return (start, end) if start != end else None


def in_quiet(quiet, now: float) -> bool:
    """Is server-local time inside the daily window (may cross midnight)?"""
    if not quiet:
        return False
    local = time.localtime(now)
    minute = local.tm_hour * 60 + local.tm_min
    start, end = quiet
    return start <= minute < end if start < end else (minute >= start or minute < end)


def clock(minutes: int) -> str:
    return f"{minutes // 60:02d}:{minutes % 60:02d}"


def joins_newest_first(path: str, max_bytes: int = 8 * 1024 * 1024):
    """Join records from the end of the shadow log (the whole file is far
    larger than anything worth reading)."""
    try:
        with open(path, "rb") as handle:
            handle.seek(max(0, handle.seek(0, 2) - max_bytes))
            lines = handle.read().splitlines()
    except OSError:
        return
    for line in reversed(lines):
        try:
            record = json.loads(line)
            if record["event_type"] == "join" and record["nick"]:
                yield record
        except (ValueError, KeyError, TypeError):
            continue


def _when(record) -> str:
    try:
        return time.strftime("%d.%m %H:%M", time.localtime(float(record["ts"])))
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        return "?"


def _line(record) -> str:
    fused = record.get("fused") or {}
    return (f"{_when(record)} {record.get('network')}/{record.get('channel')} "
            f"{record.get('nick')}: {mark(fused.get('action'))}")


def checks(evidence) -> str:
    """What the IP checks found, for a person deciding."""
    if not evidence:
        return "IP checks: not run"
    flags = [name for name, key in (("proxy", "geo_proxy"),
                                    ("hosting", "geo_hosting"),
                                    ("Tor exit", "is_tor_exit"),
                                    ("DNSBL listed", "dnsbl_hits"),
                                    ("blocklist", "blocklist_hits"),
                                    ("open proxy port", "open_proxy_ports"),
                                    ("Scamalytics blacklist", "scamalytics_blacklisted"))
             if evidence.get(key)]
    if evidence.get("dronebl_type") is not None:
        flags.append("DroneBL listed")
    for name, key in (("AbuseIPDB", "abuseipdb_score"),
                      ("IPQS", "ipqs_fraud_score"),
                      ("Scamalytics", "scamalytics_score")):
        if evidence.get(key) is not None:
            flags.append(f"{name} {evidence[key]}")
    if evidence.get("checks_failed"):
        flags.append("some checks failed")
    where = ", ".join(str(evidence[k]) for k in ("country", "isp") if evidence.get(k))
    line = "IP checks: " + (", ".join(flags) or "nothing flagged")
    return f"{line}\n{where}" if where else line


def why(record, explain) -> str:
    """Which part pushed a warn/ban classifier verdict; "" when there is
    nothing to say. Never raises: it must not stop an alert."""
    if (record.get("classifier") or {}).get("action") not in ("warn", "ban"):
        return ""
    context = record.get("context") or {}
    try:
        parts = explain(record["nick"], record.get("ident") or "", record["host"],
                        join_rate=context.get("join_rate") or 0.0,
                        account_present=bool(context.get("account_present")),
                        cross_chan_count=context.get("cross_chan_count") or 0)
    except Exception:  # noqa: BLE001
        return ""
    if not parts:
        return "Pushed by (estimate): no single part stands out"
    return "Pushed by (estimate): " + ", ".join(
        f"{part} +{drop:.0%}" for part, drop in parts)


def _detail(record, explain=None) -> str:
    fused = record.get("fused") or {}
    classifier = record.get("classifier") or {}
    out = [
        _line(record),
        f"{record.get('ident')}@{record.get('host')}",
        f"why: {fused.get('reason')}",
    ]
    if classifier.get("action"):
        out.append(f"classifier: {mark(classifier['action'])} "
                   f"{float(classifier.get('confidence') or 0):.0%}")
    if explain is not None and why(record, explain):
        out.append(why(record, explain))
    out.append(checks(record.get("evidence")))
    return "\n".join(out)


def _status(status: dict) -> str:
    on = lambda value: "on" if value else "off"
    lines = [f"Up {status['uptime_secs'] // 3600}h "
             f"{status['uptime_secs'] % 3600 // 60}m"]
    for network, channels in sorted(status["channels"].items()):
        lines.append(f"{network}: {', '.join(sorted(channels)) or 'no channels'}")
    lines.append("Shild banning: "
                 + ("OFF (kill switch)" if status["kill_switch"] else "armed"))
    lines.append(f"Devin banning: {on(status['devin_ban'])}")
    lines.append(f"Listed-host rule: {on(status['listed_rule'])}")
    if status["observe_only"]:
        lines.append(f"Watch only: {', '.join(status['observe_only'])}")
    lines.append("Bans also need op in the channel.")
    return "\n".join(lines)


def answer(command: str, argument: str, *, status, joins, explain=None) -> str:
    """`status` and `joins` are zero-argument callables, so a command only
    reads what it needs."""
    if command == "/status":
        return _status(status())
    if command == "/last":
        found = []
        for record in joins():
            found.append(_line(record))
            if len(found) >= LAST_COUNT:
                break
        return "\n".join(found) or "No joins logged."
    if command == "/check":
        wanted = argument.strip().lower()
        if not wanted:
            return "Use: /check <nick>"
        for record in joins():
            if str(record.get("nick")).lower() == wanted:
                return _detail(record, explain)
        return f"No logged join for {argument.strip()[:40]}."
    return HELP
