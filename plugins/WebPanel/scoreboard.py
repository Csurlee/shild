"""Pure logic for the ban accuracy scoreboard (Shild bans only). No supybot import.

Joins data/enforcement_actions.jsonl (real kick+bans) with the verdicts from
human_reviews.jsonl. There "ban" means the ban was right; "allow" or "warn"
means it was wrong.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

# Cause phrases from plugins/Shild `_short_ban_cause`, matched at the start of
# the cause in "SHILD: <host> <cause> (score: N)" so a host name never counts.
_RULES = (
    ("appears to be a listed botnet/proxy host", "botnet / proxy list"),
    ("has an open proxy port", "open proxy port"),
    ("is on an unallocated (bogon) ip range", "unallocated IP range"),
    ("appears to be on a proxy and be fraudulent", "proxy / fraud score"),
    ("appears to be on a proxy/vpn", "proxy / fraud score"),
    ("appears to be fraudulent", "proxy / fraud score"),
    ("is on an external fraud blacklist", "proxy / fraud score"),
)
# Early kick messages carried the fused reason instead of a host and cause.
_OLD_FORMAT = "shild: classifier "


@dataclass
class Tally:
    bans: int = 0
    right: int = 0
    wrong: int = 0

    @property
    def unreviewed(self) -> int:
        return self.bans - self.right - self.wrong

    @property
    def accuracy(self) -> Optional[float]:
        reviewed = self.right + self.wrong
        return self.right / reviewed if reviewed else None

    def add(self, verdict: str) -> None:
        self.bans += 1
        if verdict == "ban":
            self.right += 1
        elif verdict in ("allow", "warn"):
            self.wrong += 1


def rule_of(reason) -> str:
    text = str(reason or "").lower()
    if text.startswith(_OLD_FORMAT):
        return "classifier + evidence (old format)"
    parts = text.split(" ", 2)
    cause = parts[2] if len(parts) == 3 and parts[0] == "shild:" else ""
    return next((label for phrase, label in _RULES if cause.startswith(phrase)), "other")


def _month(ts) -> str:
    try:
        return time.strftime("%Y-%m", time.localtime(float(ts)))
    except (TypeError, ValueError, OverflowError, OSError):
        return "unknown"


def load_bans(path) -> list:
    """Every record in the enforcement log (human-paced and small, so read
    whole). A missing file or a half-written line contributes nothing."""
    out = []
    try:
        with Path(path).open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if isinstance(record, dict):
                    out.append(record)
    except OSError:
        return []
    return out


def build(bans: list, verdicts: dict) -> dict:
    """verdicts: history.review_verdicts() -- {ban_id: {"verdict": ...}}."""
    total, rules, channels, months = Tally(), {}, {}, {}
    for ban in bans:
        ban_id = ban.get("id")
        verdict = verdicts.get(ban_id, {}).get("verdict", "") if isinstance(ban_id, int) else ""
        total.add(verdict)
        for group, key in ((rules, rule_of(ban.get("reason"))),
                           (channels, f"{ban.get('network', '?')}/{ban.get('channel', '?')}"),
                           (months, _month(ban.get("ts")))):
            group.setdefault(key, Tally()).add(verdict)
    busiest = lambda item: (-item[1].wrong, -item[1].bans, item[0])
    return {"total": total,
            "rules": sorted(rules.items(), key=busiest),
            "channels": sorted(channels.items(), key=busiest),
            "months": sorted(months.items())}
