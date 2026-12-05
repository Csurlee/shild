"""Plain-words view of the evidence gate for /panel/gate (2026-12-04).
No supybot import.

The counts come from scripts/gate_report.analyze (computed off the request
thread). This module words them for a person and reads the newest decisions
the gate changed from the tail of the shadow log, which can be very large:
it is never read whole.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from .logs import tail_lines

_READ_LINES = 20000
_MAX_BYTES = 4 * 1024 * 1024

RULE_TEXT = {
    "contradicted": "Evidence said the user looks fine: softened to allow",
    "ban_not_corroborated": "Ban not confirmed by evidence: softened to warn",
    "soft_evidence_only": "Only weak evidence: ban softened to warn",
    "evidence_corroborated_escalation": "Evidence found trouble the classifier missed: made stricter",
    "evidence_corroborated_escalation_soft_capped": "Made stricter, but capped at warn (weak evidence)",
    "evidence_corroborated_escalation_secondary_ban": "Ban was the second guess and hard evidence agreed: made a ban",
    "evidence_corroborated_escalation_extreme_evidence": "Very strong evidence: made a ban",
}

SIGNAL_TEXT = {
    "account_present": "User is logged in to a services account",
    "dnsbl_hit": "Address is on a DNS blocklist",
    "dronebl_hit": "Address is listed by DroneBL",
    "blocklist_hit": "Address is on a downloaded blocklist",
    "no_evidence_available": "No evidence could be gathered",
}


def rule_text(rule: str) -> str:
    return RULE_TEXT.get(rule, rule)


def signal_text(signal: str) -> str:
    if signal.startswith("trust_tier="):
        return "Trusted cloak or account, level: " + signal.split("=", 1)[1]
    return SIGNAL_TEXT.get(signal, signal)


@dataclass(frozen=True)
class Change:
    """One decision the gate altered."""
    ts: float
    network: str
    channel: str
    nick: str
    host: str
    before: str
    after: str
    rule: str
    reason: str


def parse_change(line: str) -> "Optional[Change]":
    """A shadow-log line whose verdict the gate changed, else None (also for
    torn or foreign lines)."""
    try:
        rec = json.loads(line)
        gate = rec["gate"]
        if not gate.get("applied"):
            return None
        fused, raw = rec["fused"], rec["fused_raw"]
        return Change(
            ts=float(rec["ts"]), network=str(rec.get("network", "")),
            channel=str(rec.get("channel", "")), nick=str(rec.get("nick", "")),
            host=str(rec.get("host", "")), before=str(raw.get("action", "")),
            after=str(fused.get("action", "")), rule=str(gate.get("rule", "")),
            reason=str(fused.get("reason", ""))[:200])
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def recent_changes(path, n: int = 20) -> List[Change]:
    """The newest `n` changed decisions, newest first, from a bounded tail of
    the shadow log. Missing or unreadable file gives []."""
    out = [c for c in map(parse_change, tail_lines(Path(path), n=_READ_LINES, max_bytes=_MAX_BYTES))
           if c is not None]
    out.sort(key=lambda c: c.ts, reverse=True)
    return out[:n]
