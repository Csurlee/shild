"""Unit tests for scripts/reviews_to_training.py -- the human-review ->
labeled-training-JSONL join added alongside scripts/record_human_review.py.
"""
import json
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.reviews_to_training import build_labeled_row, main  # noqa: E402
from shildml import schema  # noqa: E402


def _write_jsonl(path, records):
    path.write_text(
        "".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")


def _read_jsonl(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines()
            if line.strip()]


def _shadow_row(ts=1000.0, network="undernet", channel="#bookz",
               host="146.70.237.38", action="ban", **overrides):
    row = {
        "schema_version": 2,
        "source": "limnoria-shadow",
        "ts": ts,
        "network": network,
        "channel": channel,
        "event_type": "join",
        "nick": "sinsal",
        "ident": "~sinsal",
        "host": host,
        "account": None,
        "context": {"join_rate": 4.0, "cross_chan_count": 2,
                    "account_present": False},
        "classifier": {"action": action, "confidence": 0.9,
                       "probs": {"allow": 0.1, "warn": 0.2, "ban": 0.7}},
        "ollama": None,
        "fused": {"action": action, "confidence": 0.9,
                  "source": "classifier", "reason": "spam pattern"},
        "fused_raw": {"action": action, "confidence": 0.9,
                      "source": "classifier"},
        "gate": {"applied": False, "rule": None},
        "evidence": None,
        "would_have_acted": action != "allow",
        "label_quality": "ok",
    }
    row.update(overrides)
    return row


def _review(target_ts=1000.0, verdict="ban", ts=1001.0, **overrides):
    rec = {
        "ts": ts,
        "target_ts": target_ts,
        "network": "undernet",
        "channel": "#bookz",
        "nick": "sinsal",
        "ident": "~sinsal",
        "host": "146.70.237.38",
        "verdict": verdict,
        "original_fused_action": "ban",
        "reviewer": "csurlee",
        "note": "confirmed VPN spam",
    }
    rec.update(overrides)
    return rec


def _run(tmp_path, shadow_rows, reviews, tolerance=None):
    shadow = tmp_path / "shadow.jsonl"
    revs = tmp_path / "reviews.jsonl"
    out = tmp_path / "out.jsonl"
    _write_jsonl(shadow, shadow_rows)
    _write_jsonl(revs, reviews)
    argv = ["--shadow", str(shadow), "--reviews", str(revs),
            "--out", str(out)]
    if tolerance is not None:
        argv += ["--tolerance", str(tolerance)]
    stats = main(argv)
    return stats, out


def test_matching_review_relabels_row_and_loads(tmp_path):
    """The core contract: fused.action comes from the human verdict, and
    schema.load_training_rows sees exactly that label."""
    stats, out = _run(tmp_path, [_shadow_row(action="allow")],
                      [_review(verdict="ban")])
    assert stats["rows_written"] == 1
    rows = _read_jsonl(out)
    assert len(rows) == 1
    assert rows[0]["fused"]["action"] == "ban"
    assert rows[0]["human_review"]["verdict"] == "ban"
    assert rows[0]["human_review"]["original_fused_action"] == "allow"

    loaded = schema.load_training_rows(out)
    assert len(loaded) == 1
    assert loaded[0].action == "ban"
    assert loaded[0].source == "limnoria-shadow-v2"


def test_verdict_allow_overrides_bot_ban(tmp_path):
    stats, out = _run(tmp_path, [_shadow_row(action="ban")],
                      [_review(verdict="allow")])
    assert stats["rows_written"] == 1
    loaded = schema.load_training_rows(out)
    assert [r.action for r in loaded] == ["allow"]


def test_warn_verdict_loads(tmp_path):
    stats, out = _run(tmp_path, [_shadow_row(action="ban")],
                      [_review(verdict="warn")])
    assert stats["rows_written"] == 1
    loaded = schema.load_training_rows(out)
    assert [r.action for r in loaded] == ["warn"]


def test_unmatched_review_is_counted_never_guessed(tmp_path):
    stats, out = _run(tmp_path, [_shadow_row()],
                      [_review(host="9.9.9.9")])  # different host
    assert stats["rows_written"] == 0
    assert stats["reviews_unmatched"] == 1
    assert _read_jsonl(out) == []


def test_target_ts_outside_tolerance_does_not_match(tmp_path):
    stats, out = _run(tmp_path, [_shadow_row(ts=1000.0)],
                      [_review(target_ts=1000.0 + 500.0)],
                      tolerance=120.0)
    assert stats["rows_written"] == 0
    assert stats["reviews_unmatched"] == 1


def test_target_ts_inside_tolerance_matches(tmp_path):
    stats, out = _run(tmp_path, [_shadow_row(ts=1000.0)],
                      [_review(target_ts=1000.0 + 30.0)],
                      tolerance=120.0)
    assert stats["rows_written"] == 1


def test_matching_is_case_insensitive_on_channel_and_host(tmp_path):
    stats, out = _run(
        tmp_path,
        [_shadow_row(channel="#BookZ", host="146.70.237.38")],
        [_review(channel="#bookz", host="146.70.237.38")])
    assert stats["rows_written"] == 1


def test_review_labels_only_its_closest_row(tmp_path):
    """Two shadow rows for the same host inside the tolerance window: the
    review's target_ts picks the nearer one, the other is untouched."""
    stats, out = _run(
        tmp_path,
        [_shadow_row(ts=1000.0, action="allow"),
         _shadow_row(ts=1050.0, action="allow")],
        [_review(target_ts=1045.0, verdict="ban")])
    rows = _read_jsonl(out)
    assert len(rows) == 1
    assert rows[0]["ts"] == 1050.0
    assert rows[0]["fused"]["action"] == "ban"


def test_newest_review_of_a_ban_wins(tmp_path):
    stats, out = _run(
        tmp_path, [_shadow_row()],
        [_review(verdict="ban", ts=1001.0),
         _review(verdict="allow", ts=1002.0)])
    assert stats["rows_written"] == 1
    assert stats["reviews_superseded"] == 1
    loaded = schema.load_training_rows(out)
    assert [r.action for r in loaded] == ["allow"]


def test_geo_proxy_escalation_ban_survives_loading(tmp_path):
    """The 2026-08-10 relabeling trap: a geo_proxy-only
    evidence_corroborated_escalation row loads as `warn` under current
    policy. A human `ban` verdict must NOT be undone by that correction."""
    row = _shadow_row(
        action="ban",
        gate={"applied": True, "rule": "evidence_corroborated_escalation"},
        evidence={"resolved_ip": "146.70.237.38", "geo_proxy": True},
    )
    stats, out = _run(tmp_path, [row], [_review(verdict="ban")])
    assert stats["rows_written"] == 1

    written = _read_jsonl(out)[0]
    assert written["gate"]["rule"] == "human_review"
    assert written["human_review"]["original_gate_rule"] == \
        "evidence_corroborated_escalation"
    # The evidence block itself is preserved for analysis.
    assert written["evidence"]["geo_proxy"] is True

    loaded = schema.load_training_rows(out)
    assert [r.action for r in loaded] == ["ban"]


def test_geo_proxy_row_with_warn_verdict_keeps_gate_untouched(tmp_path):
    """Only a `ban` verdict can be downgraded by the geo_proxy correction,
    so a `warn` verdict leaves the gate block exactly as recorded."""
    row = _shadow_row(
        action="ban",
        gate={"applied": True, "rule": "evidence_corroborated_escalation"},
        evidence={"resolved_ip": "146.70.237.38", "geo_proxy": True},
    )
    _, out = _run(tmp_path, [row], [_review(verdict="warn")])
    written = _read_jsonl(out)[0]
    assert written["gate"]["rule"] == "evidence_corroborated_escalation"
    assert "original_gate_rule" not in written["human_review"]
    loaded = schema.load_training_rows(out)
    assert [r.action for r in loaded] == ["warn"]


def test_hard_evidence_ban_keeps_gate_untouched(tmp_path):
    """When the evidence DOES hard-corroborate, the loader would keep the
    ban anyway -- no rewrite needed, original gate preserved."""
    row = _shadow_row(
        action="ban",
        gate={"applied": True, "rule": "evidence_corroborated_escalation"},
        evidence={"resolved_ip": "146.70.237.38", "geo_proxy": True,
                  "dronebl_type": "ssh"},
    )
    _, out = _run(tmp_path, [row], [_review(verdict="ban")])
    written = _read_jsonl(out)[0]
    assert written["gate"]["rule"] == "evidence_corroborated_escalation"
    loaded = schema.load_training_rows(out)
    assert [r.action for r in loaded] == ["ban"]


def test_would_have_acted_false_does_not_make_label_unusable(tmp_path):
    """A row the bot would NOT have acted on (kill switch, degraded path)
    still carries a trustworthy human verdict -- would_have_acted is
    recomputed from the verdict so upcast_v2 doesn't mark it unusable."""
    row = _shadow_row(action="allow", would_have_acted=False,
                      fused={"action": "allow", "confidence": 0.0,
                             "source": "degraded", "reason": "ollama down"})
    stats, out = _run(tmp_path, [row], [_review(verdict="ban")])
    assert stats["rows_written"] == 1
    written = _read_jsonl(out)[0]
    assert written["would_have_acted"] is True
    loaded = schema.load_training_rows(out)
    assert [r.action for r in loaded] == ["ban"]


def test_unusable_and_ignored_label_quality_stay_excluded(tmp_path):
    """label_quality is preserved verbatim: the loader's deliberate
    exclusions still apply to human-labeled rows."""
    for quality in ("unusable", "ignored"):
        case_dir = tmp_path / quality
        case_dir.mkdir()
        row = _shadow_row(action="allow", label_quality=quality)
        _, out = _run(case_dir, [row], [_review(verdict="ban")])
        assert schema.load_training_rows(out) == []


def test_invalid_verdict_review_is_not_matched(tmp_path):
    stats, out = _run(tmp_path, [_shadow_row()],
                      [_review(verdict="kick")])  # not in allow/warn/ban
    assert stats["rows_written"] == 0
    assert stats["reviews_invalid"] == 1


def test_review_missing_target_ts_is_invalid(tmp_path):
    review = _review()
    del review["target_ts"]
    stats, out = _run(tmp_path, [_shadow_row()], [review])
    assert stats["rows_written"] == 0
    assert stats["reviews_invalid"] == 1


def test_inputs_are_never_modified(tmp_path):
    shadow = tmp_path / "shadow.jsonl"
    revs = tmp_path / "reviews.jsonl"
    out = tmp_path / "out.jsonl"
    _write_jsonl(shadow, [_shadow_row(action="allow")])
    _write_jsonl(revs, [_review(verdict="ban")])
    shadow_before = shadow.read_bytes()
    revs_before = revs.read_bytes()

    main(["--shadow", str(shadow), "--reviews", str(revs),
          "--out", str(out)])

    assert shadow.read_bytes() == shadow_before
    assert revs.read_bytes() == revs_before


def test_output_refuses_to_clobber_an_input(tmp_path):
    shadow = tmp_path / "shadow.jsonl"
    revs = tmp_path / "reviews.jsonl"
    _write_jsonl(shadow, [_shadow_row()])
    _write_jsonl(revs, [_review()])
    with pytest.raises(SystemExit):
        main(["--shadow", str(shadow), "--reviews", str(revs),
              "--out", str(shadow)])


def test_no_reviews_writes_empty_output_without_scanning(tmp_path):
    stats, out = _run(tmp_path, [_shadow_row()], [])
    assert stats["rows_written"] == 0
    assert stats["reviews_usable"] == 0
    assert stats["shadow_rows_scanned"] == 0
    assert _read_jsonl(out) == []


def test_malformed_shadow_lines_are_skipped(tmp_path):
    shadow = tmp_path / "shadow.jsonl"
    shadow.write_text(
        "not json\n" + json.dumps(_shadow_row()) + "\n", encoding="utf-8")
    revs = tmp_path / "reviews.jsonl"
    out = tmp_path / "out.jsonl"
    _write_jsonl(revs, [_review(verdict="ban")])
    stats = main(["--shadow", str(shadow), "--reviews", str(revs),
                  "--out", str(out)])
    assert stats["rows_written"] == 1


def test_build_labeled_row_preserves_shadow_fields():
    raw = _shadow_row(action="allow")
    review = {"verdict": "ban", "reviewer": "csurlee", "note": "n",
              "review_ts": 1001.0, "target_ts": 1000.0, "ban_id": 7,
              "original_fused_action": "allow"}
    out = build_labeled_row(raw, review)
    # Everything except the relabeled fields is untouched.
    for key in ("ts", "network", "channel", "nick", "ident", "host",
                "context", "classifier", "evidence", "label_quality"):
        assert out[key] == raw[key]
    assert out["fused"]["source"] == "classifier"  # provenance kept
    assert out["human_review"]["ban_id"] == 7
    # The shadow row's own pre-review action is the recorded original,
    # not the review's original_fused_action field.
    assert out["human_review"]["original_fused_action"] == "allow"


def test_original_fused_action_falls_back_to_review_field():
    """When the shadow row's fused block has no action, the review's own
    original_fused_action (from the enforcement record) is the fallback."""
    raw = _shadow_row(action="allow", fused={"confidence": 0.5})
    review = {"verdict": "ban", "reviewer": "csurlee", "note": "",
              "review_ts": 1001.0, "target_ts": 1000.0, "ban_id": None,
              "original_fused_action": "warn"}
    out = build_labeled_row(raw, review)
    assert out["human_review"]["original_fused_action"] == "warn"
