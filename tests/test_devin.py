import json

from shildml import devin
from shildml import evidence as evidence_mod


def test_parse_accepts_json_inside_chatter_and_strips_control_codes():
    out = 'Sure:\n{"action":"warn","confidence":0.6,"reason":"line\\r\\nQUIT \\u0001x\\u0003"}\n'
    advice = devin.parse_advice(out)
    assert advice.ok and advice.action == "warn"
    assert all(c.isprintable() for c in advice.reason)


def test_parse_rejects_bad_answers():
    for out in ("", "no json", '{"action":"kill","confidence":1,"reason":""}',
                '{"action":"ban","confidence":7,"reason":""}', '{"action":"ban"}'):
        assert not devin.parse_advice(out).ok, out


def test_lockdown_config_denies_tools_and_is_rewritten(tmp_path):
    path = devin.prepare_workdir(tmp_path, "m")
    path.write_text("{}")
    config = json.loads(devin.prepare_workdir(tmp_path, "m").read_text())
    deny = config["permissions"]["deny"]
    for tool in ("read", "exec", "write", "grep", "webfetch", "web_search", "mcp__*"):
        assert tool in deny
    assert "allow" not in config["permissions"]
    assert not any(config["read_config_from"].values())


def test_run_uses_auto_permission_mode_and_cleans_up(tmp_path):
    fake = tmp_path / "devin"
    fake.write_text('#!/bin/sh\necho "$@"\nenv\n')
    fake.chmod(0o755)
    output, error = devin.run("hi", workdir=tmp_path / "w", binary=str(fake))
    assert not error
    assert "--permission-mode auto " in output
    assert not list((tmp_path / "w").glob("prompt-*"))


def test_run_reports_missing_binary(tmp_path):
    assert devin.run("hi", workdir=tmp_path, binary=str(tmp_path / "nope"))[1]


def test_worth_asking_only_with_a_signal():
    assert not devin.worth_asking(None)
    assert not devin.worth_asking(evidence_mod.HostEvidence())
    assert devin.worth_asking(evidence_mod.HostEvidence(geo_hosting=True))


def test_rate_limiter_caps_hour_and_day():
    limiter = devin.RateLimiter()
    assert [limiter.allow(2, 3, now=t) for t in (0, 1, 2)] == [True, True, False]
    assert limiter.allow(2, 3, now=4000)
    assert not limiter.allow(2, 3, now=8000)
    assert limiter.allow(2, 3, now=90000)
