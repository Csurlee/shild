"""The listed-host ban rule: shildml.fusion.apply_listed_rule."""
import pytest

from shildml import evidence, fusion


def _decision(action="allow", **kw):
    base = dict(action=action, confidence=0.5, source="classifier", reason="r")
    base.update(kw)
    return fusion.FusedDecision(**base)


def _ev(**kw):
    return evidence.HostEvidence(**kw)


@pytest.mark.parametrize("action", ["allow", "warn"])
@pytest.mark.parametrize("found", [
    {"dronebl_type": "IRC Drone"}, {"abuseipdb_score": 50},
    {"ipqs_fraud_score": 90}, {"scamalytics_score": 75},
])
def test_listing_or_score_bans(action, found):
    out = fusion.apply_listed_rule(_decision(action), _ev(**found))
    assert out.action == "ban" and out.gate_applied
    assert out.gate_rule == "listed_host_ban" and out.confidence == 0.5
    assert out.reason.startswith("listed-host rule: ")


@pytest.mark.parametrize("ev", [
    None, _ev(), _ev(abuseipdb_score=49), _ev(geo_proxy=True),
    _ev(abuseipdb_score=100, account_present=True),
    _ev(dronebl_type="IRC Drone", trust_tier=evidence.TRUST_REGISTERED),
])
def test_everything_else_is_left_alone(ev):
    before = _decision()
    assert fusion.apply_listed_rule(before, ev) is before


def test_classifier_alone_never_bans():
    before = _decision("warn")
    classifier_says_ban_but_clean = _ev(abuseipdb_score=0)
    assert fusion.apply_listed_rule(before, classifier_says_ban_but_clean) is before


@pytest.mark.parametrize("kw", [
    {"source": "trust"}, {"source": "ignore"}, {"degraded": True},
])
def test_bypassed_and_degraded_decisions_stay(kw):
    before = _decision(**kw)
    assert fusion.apply_listed_rule(before, _ev(abuseipdb_score=100)) is before
