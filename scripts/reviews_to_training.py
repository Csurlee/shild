"""Builds a human-labeled training JSONL from the shadow decision log and
the human review log -- the deliberate, reviewed counterpart to
scripts/record_human_review.py's "does NOT feed shildml.train
automatically" note. Nothing here trains or promotes a model; it only
writes a new file for a person to feed to `python -m shildml.train` later.

Inputs (both append-only, both opened read-only -- never modified):

- reviews: data/human_reviews.jsonl, as written by Shild._review_ban
  (plugins/Shild/plugin.py, verdicts "ban"/"allow") and by
  scripts/record_human_review.py (verdicts "ban"/"warn"/"allow").
- shadow:   data/shadow_decisions.jsonl, the v2 records written by
  plugins/Shild/collector.py. Over 100 MB on the live bot, so it is
  streamed line by line via shildml.schema.read_jsonl -- the whole file
  is never held in memory, and only rows that match a review are kept.

Matching: a review pairs with a shadow row on (network, channel, host)
-- compared case-insensitively, since IRC channel names and hostnames
are -- plus |row.ts - review.target_ts| <= --tolerance seconds.
target_ts is the shadow row's own ts when recorded via
record_human_review.py, and the enforcement record's ts when recorded
via _review_ban; both are written within the same _finish() call, so
the default 120s window (same reasoning as WebPanel history's
_ACTION_MATCH_WINDOW) covers the gap without bridging two genuinely
separate joins by the same host -- the closest-ts candidate always wins
that ambiguity.

One review labels at most one row (its closest match), and one row takes
at most one review: when several reviews claim the same row, the NEWEST
review (largest review `ts`) wins -- the same "latest wins" rule
Shild._find_review uses. Reviews matching no row, and reviews superseded
by a newer review of the same row, are counted and printed -- never
guessed at.

Output rows are copies of the shadow rows with the label taken from the
human verdict:

- `fused.action` is set to the verdict; the row's own pre-review
  fused.action is kept in `human_review.original_fused_action`, with the
  review's `original_fused_action` field (what the enforcement record
  recorded) used only as a fallback when the shadow row lacks one.
- `would_have_acted` is recomputed as `verdict != "allow"` so
  schema.upcast_v2's consistency check doesn't mark a human-labeled
  ban/warn "unusable" just because the bot itself would have allowed.
- `gate.rule` is rewritten to "human_review" ONLY when the verdict is
  "ban", the row's gate rule is "evidence_corroborated_escalation", and
  the recorded evidence lacks hard corroboration -- the exact case
  schema._corrected_v2_action would otherwise relabel ban->warn at load
  time (the 2026-08-10 geo_proxy-only correction, see schema.py's
  docstring), silently undoing the human label. The original rule is
  preserved in `human_review.original_gate_rule`. Every other row keeps
  its gate/evidence blocks untouched.
- `label_quality` is preserved verbatim: rows the collector already
  marked "unusable"/"ignored" stay that way, so shildml.schema.
  load_training_rows keeps excluding them -- a human verdict does not
  resurrect a degraded decision or an ignore-listed host.

Verified end-to-end: every output row is run through
schema.upcast_v2 before being written, and only rows whose loaded
TrainingRow.action equals the human verdict are emitted (a mismatch is
counted in `label_survival_failures` and the row skipped -- defensive;
with the gate fix above it should never trigger).

Usage:
    python scripts/reviews_to_training.py \
        --reviews data/human_reviews.jsonl \
        --shadow data/shadow_decisions.jsonl \
        --out data/human_labeled_decisions.jsonl
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from shildml import evidence as _evidence
from shildml import schema

DEFAULT_REVIEWS = "data/human_reviews.jsonl"
DEFAULT_SHADOW = "data/shadow_decisions.jsonl"
DEFAULT_OUT = "data/human_labeled_decisions.jsonl"
# See plugins/WebPanel/history.py's _ACTION_MATCH_WINDOW: shadow write and
# enforcement record are the same event, sub-second apart in practice.
DEFAULT_TOLERANCE = 120.0

_VALID_VERDICTS = {"allow", "warn", "ban"}


def _as_float(value):
    """int/float (not bool) -> float, else None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _match_key(network, channel, host):
    """Case-insensitive (network, channel, host) triple, or None when any
    part is missing/empty -- the fields a review and a shadow row must
    agree on before timestamps are even considered."""
    if not all(isinstance(v, str) and v for v in (network, channel, host)):
        return None
    return (network.lower(), channel.lower(), host.lower())


def _load_reviews(path) -> tuple[list[dict], int]:
    """Parse the human reviews file into matchable records.

    Returns (reviews, invalid_count). A review is matchable only with a
    usable (network, channel, host) key, a numeric target_ts, and a
    verdict in shildml's 3-class vocabulary -- anything else is counted
    invalid rather than guessed at.
    """
    reviews = []
    invalid = 0
    for rec in schema.read_jsonl(path):
        key = _match_key(rec.get("network"), rec.get("channel"), rec.get("host"))
        target_ts = _as_float(rec.get("target_ts"))
        verdict = rec.get("verdict")
        if key is None or target_ts is None or verdict not in _VALID_VERDICTS:
            invalid += 1
            continue
        reviews.append({
            "key": key,
            "network": rec.get("network"),
            "channel": rec.get("channel"),
            "host": rec.get("host"),
            "nick": rec.get("nick"),
            "target_ts": target_ts,
            "review_ts": _as_float(rec.get("ts")) or 0.0,
            "verdict": verdict,
            "reviewer": rec.get("reviewer"),
            "note": rec.get("note") or "",
            "ban_id": rec.get("ban_id"),
            "original_fused_action": rec.get("original_fused_action"),
        })
    return reviews, invalid


def _row_key(raw: dict):
    return _match_key(raw.get("network"), raw.get("channel"), raw.get("host"))


def _gate_needs_neutralizing(raw: dict, verdict: str) -> bool:
    """True exactly when schema.upcast_v2's 2026-08-10 geo_proxy correction
    would relabel this row's human `ban` verdict down to `warn` at load
    time -- i.e. the only case where copying the row verbatim would NOT
    preserve the human label."""
    if verdict != "ban":
        return False
    gate = raw.get("gate")
    if not isinstance(gate, dict) or gate.get("rule") != "evidence_corroborated_escalation":
        return False
    ev = _evidence.HostEvidence.from_dict(raw.get("evidence") or {})
    return not ev.hard_corroborates_bad()


def build_labeled_row(raw: dict, review: dict) -> dict:
    """One shadow row + its winning review -> the output record: the same
    shadow row, with fused.action taken from the human verdict and the
    review's provenance recorded alongside. See the module docstring for
    why would_have_acted is recomputed and when gate.rule is rewritten."""
    out = dict(raw)
    fused = dict(raw.get("fused") or {})
    original_action = fused.get("action")
    verdict = review["verdict"]

    fused["action"] = verdict
    out["fused"] = fused
    out["would_have_acted"] = verdict != "allow"

    human_review = {
        "verdict": verdict,
        "reviewer": review.get("reviewer"),
        "review_ts": review.get("review_ts"),
        "note": review.get("note") or "",
        "target_ts": review.get("target_ts"),
        "ban_id": review.get("ban_id"),
        "original_fused_action": (
            original_action
            if original_action is not None
            else review.get("original_fused_action")
        ),
    }

    if _gate_needs_neutralizing(raw, verdict):
        gate = dict(raw.get("gate") or {})
        human_review["original_gate_rule"] = gate.get("rule")
        gate["rule"] = "human_review"
        out["gate"] = gate

    out["human_review"] = human_review
    return out


def _label_survives(row: dict, verdict: str) -> bool:
    """The contract this script exists to keep: after shildml.schema's
    own load-time corrections, the row's action IS the human verdict."""
    loaded = schema.upcast_v2(row)
    return loaded is not None and loaded.action == verdict


def build_training_rows(shadow_path, reviews_path, out_path,
                        tolerance: float = DEFAULT_TOLERANCE) -> dict:
    """Stream `shadow_path` once, match rows to reviews, write labeled
    rows to `out_path` (truncated, not appended -- reruns are
    idempotent). Returns a stats dict; also prints the unmatched-review
    report to stdout."""
    reviews, invalid_reviews = _load_reviews(reviews_path)
    stats = {
        "reviews_total": len(reviews) + invalid_reviews,
        "reviews_usable": len(reviews),
        "reviews_invalid": invalid_reviews,
        "reviews_matched": 0,
        "reviews_unmatched": 0,
        "reviews_superseded": 0,
        "shadow_rows_scanned": 0,
        "rows_written": 0,
        "verdict_counts": {},
        "label_survival_failures": 0,
    }

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    if not reviews:
        # Nothing to match -- don't touch the shadow file at all.
        out.write_text("", encoding="utf-8")
        return stats

    # Single pass: buffer ONLY rows that have at least one review
    # candidate (a handful, since reviews are human-paced). Each pending
    # entry keeps its candidate (diff, review_index) pairs so the
    # review-centric assignment below can pick each review's closest row.
    reviews_by_key = {}
    for ri, rev in enumerate(reviews):
        reviews_by_key.setdefault(rev["key"], []).append(ri)

    pending = []  # {"raw": dict, "cands": [(diff, review_index), ...]}
    for raw in schema.read_jsonl(shadow_path):
        stats["shadow_rows_scanned"] += 1
        ts = _as_float(raw.get("ts"))
        key = _row_key(raw)
        if ts is None or key is None:
            continue
        cands = []
        for ri in reviews_by_key.get(key, ()):
            rev = reviews[ri]
            diff = abs(ts - rev["target_ts"])
            if diff <= tolerance:
                cands.append((diff, ri))
        if cands:
            pending.append({"raw": raw, "cands": cands})

    # Review-centric assignment: each review claims the pending row with
    # the smallest |ts - target_ts|. Then each row keeps only the NEWEST
    # review among its claimants; losers are superseded, not re-aimed.
    claims = {}  # review_index -> (diff, pending_index)
    for pi, entry in enumerate(pending):
        for diff, ri in entry["cands"]:
            if ri not in claims or diff < claims[ri][0]:
                claims[ri] = (diff, pi)

    by_row = {}  # pending_index -> [(review_ts, diff, review_index), ...]
    for ri, (diff, pi) in claims.items():
        by_row.setdefault(pi, []).append((reviews[ri]["review_ts"], diff, ri))

    winners = {}  # pending_index -> review dict
    for pi, cands in by_row.items():
        # Newest review wins; smallest ts diff breaks ties.
        cands.sort(key=lambda c: (-c[0], c[1]))
        winners[pi] = reviews[cands[0][2]]

    stats["reviews_matched"] = len(claims)
    stats["reviews_unmatched"] = len(reviews) - len(claims)
    stats["reviews_superseded"] = len(claims) - len(winners)

    verdict_counts = Counter()
    with out.open("w", encoding="utf-8") as fh:
        for pi, entry in enumerate(pending):
            review = winners.get(pi)
            if review is None:
                continue
            labeled = build_labeled_row(entry["raw"], review)
            if not _label_survives(labeled, review["verdict"]):
                stats["label_survival_failures"] += 1
                continue
            fh.write(json.dumps(labeled, sort_keys=True))
            fh.write("\n")
            stats["rows_written"] += 1
            verdict_counts[review["verdict"]] += 1
    stats["verdict_counts"] = dict(verdict_counts)

    # Reporting: unmatched/superseded reviews are listed, never guessed.
    claimed_rows = set()
    for ri, (_, pi) in claims.items():
        if winners.get(pi) is reviews[ri]:
            claimed_rows.add(ri)
    for ri, rev in enumerate(reviews):
        if ri in claimed_rows:
            continue
        kind = "superseded" if ri in claims else "unmatched"
        print(
            f"{kind} review: {rev.get('nick') or '?'} {rev['host']} "
            f"{rev['network']}/{rev['channel']} target_ts={rev['target_ts']} "
            f"verdict={rev['verdict']} reviewer={rev.get('reviewer')}"
        )
    return stats


def main(argv=None) -> dict:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--reviews", default=DEFAULT_REVIEWS,
                   help="human reviews JSONL (human_reviews.jsonl)")
    p.add_argument("--shadow", default=DEFAULT_SHADOW,
                   help="shadow decisions JSONL (shadow_decisions.jsonl)")
    p.add_argument("--out", default=DEFAULT_OUT,
                   help="output JSONL of human-labeled shadow rows")
    p.add_argument("--tolerance", type=float, default=DEFAULT_TOLERANCE,
                   help="max seconds between review target_ts and row ts")
    args = p.parse_args(argv)

    # Never let the output path clobber either input.
    out_real = str(Path(args.out).resolve())
    for name, path in (("--reviews", args.reviews), ("--shadow", args.shadow)):
        if Path(path).exists() and str(Path(path).resolve()) == out_real:
            p.error(f"--out must not be the same file as {name}")

    stats = build_training_rows(args.shadow, args.reviews, args.out,
                                tolerance=args.tolerance)
    print(
        f"reviews={stats['reviews_usable']} usable "
        f"({stats['reviews_invalid']} invalid, {stats['reviews_total']} total)  "
        f"shadow_rows_scanned={stats['shadow_rows_scanned']}  "
        f"rows_written={stats['rows_written']}  "
        f"matched={stats['reviews_matched']} "
        f"unmatched={stats['reviews_unmatched']} "
        f"superseded={stats['reviews_superseded']}"
        + (f"  label_survival_failures={stats['label_survival_failures']}"
           if stats["label_survival_failures"] else "")
    )
    if stats["verdict_counts"]:
        print("verdicts: " + ", ".join(
            f"{v}={n}" for v, n in sorted(stats["verdict_counts"].items())))
    return stats


if __name__ == "__main__":
    main()
