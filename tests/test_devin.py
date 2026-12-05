import json

from shildml import devin, fusion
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


def test_ban_rule():
    ev = evidence_mod.HostEvidence
    ban = fusion.ClassifierResult(action="ban", confidence=0.498)
    allow = fusion.ClassifierResult(action="allow", confidence=0.9)
    assert devin.ban_rule(ev(), ban) == ["the classifier says ban"]
    assert devin.ban_rule(ev(dronebl_type="x"), allow) == ["listed on DroneBL"]
    assert devin.ban_rule(ev(abuseipdb_score=50), None) == ["AbuseIPDB score 50"]
    assert devin.ban_rule(ev(ipqs_fraud_score=90, scamalytics_score=49), None) == [
        "IPQS score 90"]
    assert devin.ban_rule(ev(abuseipdb_score=49, geo_proxy=True), allow) == []
    assert devin.ban_rule(None, ban) == []
    assert devin.ban_rule(ev(abuseipdb_score=99, account_present=True), ban) == []
    assert devin.ban_rule(ev(abuseipdb_score=99, trust_tier="strong"), ban) == []


def test_prompt_carries_rule_and_every_check():
    checks = evidence_mod.HostEvidence(isp="Bad\r\nISP", abuseipdb_score=81).to_dict()
    data = devin.join_data(
        nick="n", ident="i", host="h", network="net", channel="#c",
        evidence_summary="s", classifier={"action": "ban"},
        host_checks=checks, rule_met=["AbuseIPDB score 81"])
    assert set(data["host_checks"]) == set(checks)
    assert data["host_checks"]["isp"] == "Bad ISP"
    prompt = devin.build_join_prompt(data)
    assert "50 or higher" in prompt and "AbuseIPDB score 81" in prompt


def test_owner_examples_carry_no_identity(tmp_path):
    log = tmp_path / "devin_advice.jsonl"
    checks = evidence_mod.HostEvidence(
        resolved_ip="203.0.113.9", cloak="x.users.example", isp="SomeISP",
        abuseipdb_score=81).to_dict()

    def record(ts, **extra):
        return dict({"ts": ts, "host": "secret.host", "nick": "secretnick",
                     "sent": {"nick": "secretnick", "host": "secret.host",
                              "channel": "#secret", "network": "secretnet",
                              "host_checks": checks,
                              "local_classifier": {"action": "ban"}}}, **extra)

    old = {"ts": 0.5, "host": "secret.host"}  # logged before check data was kept
    log.write_text("".join(json.dumps(r) + "\n" for r in
                           [old] + [record(float(i)) for i in range(1, 10)]))
    assert devin.owner_examples(log) == []
    marks = [{"key": devin.review_key(record(float(i))), "verdict": "warn"}
             for i in range(1, 9)]
    marks.append({"key": devin.review_key(old), "verdict": "ban"})
    devin.reviews_path(log).write_text(
        "".join(json.dumps(m) + "\n" for m in marks))
    examples = devin.owner_examples(log)
    assert len(examples) == 6
    assert examples[0]["correct_action"] == "warn"
    assert examples[0]["host_checks"]["abuseipdb_score"] == 81
    text = json.dumps(examples)
    for secret in ("secretnick", "secret.host", "#secret", "secretnet",
                   "203.0.113.9", "x.users.example"):
        assert secret not in text
    assert "owner_examples" in devin.build_join_prompt({"owner_examples": examples})
