"""Pure tests for plugins/WebPanel/scoreboard.py and render.scoreboard_section."""
import json

from plugins.WebPanel import render, scoreboard

AUG = 1786492800.0   # 2026-08-12
SEP = 1789171200.0   # 2026-09-12


def _ban(ban_id, channel="#a", reason="SHILD: h appears to be on a proxy and be fraudulent (score: 90) [ID: 1]", ts=AUG):
    return {"id": ban_id, "network": "undernet", "channel": channel, "reason": reason, "ts": ts}


def test_totals_and_verdict_mapping():
    bans = [_ban(1), _ban(2), _ban(3), _ban(4), {"network": "undernet", "channel": "#a", "ts": AUG}]
    verdicts = {1: {"verdict": "ban"}, 2: {"verdict": "allow"}, 3: {"verdict": "warn"}}
    total = scoreboard.build(bans, verdicts)["total"]
    assert (total.bans, total.right, total.wrong, total.unreviewed) == (5, 1, 2, 2)
    assert round(total.accuracy, 3) == 0.333


def test_no_reviews_means_no_accuracy():
    board = scoreboard.build([_ban(1)], {})
    assert board["total"].accuracy is None
    assert "no reviews yet" in render.scoreboard_section(board)


def test_groups_by_rule_channel_and_month():
    bans = [_ban(1), _ban(2, "#b", "SHILD: h has an open proxy port (score: 1)", SEP),
            _ban(3, reason="SHILD: classifier ban (90%) corroborated by evidence: x"),
            _ban(4, reason="SHILD: h appears to be a listed botnet/proxy host (score: 2)")]
    board = scoreboard.build(bans, {2: {"verdict": "allow"}})
    rules = dict(board["rules"])
    assert rules["proxy / fraud score"].bans == 1
    assert rules["open proxy port"].wrong == 1
    assert rules["classifier + evidence (old format)"].bans == 1
    assert rules["botnet / proxy list"].bans == 1
    assert dict(board["channels"])["undernet/#b"].wrong == 1
    assert [m for m, _ in board["months"]] == ["2026-08", "2026-09"]


def test_host_name_never_decides_the_rule():
    reason = "SHILD: bogon.example.org has an open proxy port (score: 1) [ID: 2]"
    assert scoreboard.rule_of(reason) == "open proxy port"
    assert scoreboard.rule_of("SHILD: bogon.example.org matches known abuse patterns") == "other"


def test_missing_and_half_written_logs(tmp_path):
    assert scoreboard.load_bans(tmp_path / "none.jsonl") == []
    path = tmp_path / "e.jsonl"
    path.write_text(json.dumps(_ban(1)) + '\n[1]\n{"id": 2, "netw')
    assert len(scoreboard.load_bans(path)) == 1
    assert scoreboard.build([{"ts": "bad", "reason": 5, "id": "x"}], {})["total"].bans == 1


def test_log_values_are_escaped():
    html = render.scoreboard_section(scoreboard.build([_ban(1, "<script>")], {}))
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "/panel/history?plugin=Shild" in html
