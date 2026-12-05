"""Probation rules (ISA ISC-42/43): the pure halves of the feature.

plugins/Shild/probation.py decides whether a JOIN was "let in but
doubted"; plugins/SpamGuard/probation.py decides what a watched
probationer's message looks like. The IRC plumbing (probation_add,
_check_probation, _maybe_probation) is covered by the plugin tests in
plugins/Shild/test.py and plugins/SpamGuard/test.py.
"""
import pytest

from plugins.Shild import probation as shild_probation
from plugins.SpamGuard import probation as sg_probation
from plugins.SpamGuard import heuristics
from shildml import evidence, fusion


def _fused(action="allow", source="classifier", degraded=False, **kw):
    base = dict(action=action, confidence=0.5, source=source, reason="r",
                degraded=degraded)
    base.update(kw)
    return fusion.FusedDecision(**base)


def _ev(**kw):
    return evidence.HostEvidence(**kw)


# ---- Shild side: was this joiner let in but doubted? ----

@pytest.mark.parametrize("action", ["warn", "ban"])
def test_doubted_when_fused_says_warn_or_ban(action):
    assert shild_probation.doubted(
        event_type="join", classifier_action="allow",
        fused=_fused(action), evidence=None)


def test_doubted_when_only_the_classifier_says_warn():
    # The fused verdict allowed it (e.g. the evidence gate downgraded
    # it), but the classifier itself doubted -- still probation-worthy
    # per the spec's "classifier says warn or ban".
    assert shild_probation.doubted(
        event_type="join", classifier_action="warn",
        fused=_fused("allow"), evidence=None)


@pytest.mark.parametrize("flag", ["geo_proxy", "geo_hosting"])
def test_doubted_when_address_is_proxy_or_hosting(flag):
    assert shild_probation.doubted(
        event_type="join", classifier_action="allow",
        fused=_fused("allow"), evidence=_ev(**{flag: True}))


def test_clean_allow_is_not_doubted():
    assert not shild_probation.doubted(
        event_type="join", classifier_action="allow",
        fused=_fused("allow"), evidence=_ev())


@pytest.mark.parametrize("source", ["trust", "ignore"])
def test_trusted_and_ignored_hosts_are_never_doubted(source):
    # Trusted cloaks, services accounts and Shild's ignoreList all
    # resolve to these sources BEFORE any doubt can form -- and even a
    # proxy-flagged evidence record can't resurrect them.
    assert not shild_probation.doubted(
        event_type="join", classifier_action="ban",
        fused=_fused("ban", source=source), evidence=_ev(geo_proxy=True))


def test_gated_trusted_cloak_is_never_doubted():
    # The real-world shape: a confident classifier ban against a
    # registered cloak is downgraded by the evidence gate to `allow`
    # with source "classifier+evidence" -- NOT "trust" -- so only the
    # evidence object's own trust_tier catches it.
    gated = _fused("allow", source="classifier+evidence",
                   gate_applied=True, gate_rule="contradicted")
    assert not shild_probation.doubted(
        event_type="join", classifier_action="ban", fused=gated,
        evidence=_ev(trust_tier=evidence.TRUST_REGISTERED))
    assert not shild_probation.doubted(
        event_type="join", classifier_action="ban", fused=gated,
        evidence=_ev(account_present=True))


def test_services_account_tag_is_never_doubted():
    # evidence.enabled off means no evidence object at all -- the raw
    # IRCv3 account tag is the only services signal left.
    assert not shild_probation.doubted(
        event_type="join", classifier_action="ban",
        fused=_fused("ban"), evidence=None, account="NickServ")
    # A bare "*" (no account) or no tag at all changes nothing.
    assert shild_probation.doubted(
        event_type="join", classifier_action="ban",
        fused=_fused("ban"), evidence=None, account="*")
    assert shild_probation.doubted(
        event_type="join", classifier_action="ban",
        fused=_fused("ban"), evidence=None)


def test_degraded_decision_is_never_doubted():
    assert not shild_probation.doubted(
        event_type="join", classifier_action="ban",
        fused=_fused("ban", degraded=True), evidence=_ev(geo_proxy=True))


def test_non_join_events_are_never_doubted():
    assert not shild_probation.doubted(
        event_type="message", classifier_action="ban",
        fused=_fused("ban"), evidence=_ev(geo_proxy=True))


def test_missing_fused_or_classifier_is_handled():
    assert not shild_probation.doubted(
        event_type="join", classifier_action=None, fused=None, evidence=None)
    # geo flags alone still count when there is no classifier result.
    assert shild_probation.doubted(
        event_type="join", classifier_action=None,
        fused=_fused("allow"), evidence=_ev(geo_hosting=True))


# ---- SpamGuard side: what does a probation message look like? ----

@pytest.mark.parametrize("text", [
    "check this http://spam.example/x out",
    "free stuff at https://bad.example",
    "www.evil.example is live",
    "visit badsite.com now",          # bare domain, common TLD
])
def test_link_detection(text):
    assert sg_probation.has_link(text)


@pytest.mark.parametrize("text", [
    "just chatting about e.g. stuff",
    "version 1.2.3 is out",
    "the U.S. election",
    "no links here at all",
])
def test_non_links(text):
    assert not sg_probation.has_link(text)


def test_channel_advert_needs_other_channel_and_invite():
    assert sg_probation.is_channel_advert("join #freechat for fun", "#windrop")
    assert sg_probation.is_channel_advert("come to #spamchan !", "#windrop")
    # A bare mention of another channel is not an advert.
    assert not sg_probation.is_channel_advert("lol #otherchan is great", "#windrop")
    # Referring to the channel you're already in never counts.
    assert not sg_probation.is_channel_advert("join the fun in #windrop", "#windrop")


def test_message_reasons_link_and_advert():
    reasons = sg_probation.message_reasons(
        "join #freechat http://x.example", channel="#windrop",
        channel_nicks=(), exclude_nick="spammer",
        hilight_limit=4, hilight_min_len=3)
    assert "link" in reasons and "channel advert" in reasons


def test_message_reasons_mass_highlight_uses_channel_nicks():
    nicks = ["alice", "bob", "carol", "dave"]
    reasons = sg_probation.message_reasons(
        "hey alice bob carol dave look", channel="#windrop",
        channel_nicks=nicks, exclude_nick="spammer",
        hilight_limit=4, hilight_min_len=3)
    assert any(r.startswith("mass highlight") for r in reasons)
    # Under the limit, and the sender's own nick never counts.
    assert sg_probation.message_reasons(
        "hey alice bob", channel="#windrop",
        channel_nicks=nicks, exclude_nick="spammer",
        hilight_limit=4, hilight_min_len=3) == []


def test_clean_message_has_no_reasons():
    assert sg_probation.message_reasons(
        "morning all, coffee?", channel="#windrop",
        channel_nicks=["alice"], exclude_nick="spammer",
        hilight_limit=4, hilight_min_len=3) == []


def test_fast_repeats_counts_identical_texts_only():
    fr = sg_probation.FastRepeats(limit=3, window_secs=10.0)
    key = ("net", "#chan", "spammer")
    assert fr.count(key, "buy my stuff", 100.0) == 1
    assert fr.count(key, "buy my stuff!", 101.0) == 1   # different text
    assert fr.count(key, "buy my stuff", 102.0) == 2
    assert fr.count(key, "BUY MY   STUFF", 103.0) == 3  # normalized equal
    # Aged-out entries stop counting.
    assert fr.count(key, "buy my stuff", 200.0) == 1


def test_fast_repeats_window_and_prune():
    fr = sg_probation.FastRepeats(limit=3, window_secs=10.0)
    key = ("net", "#chan", "spammer")
    fr.count(key, "spam", 0.0)
    fr.count(key, "spam", 1.0)
    fr.prune(100.0)
    assert key not in fr._seen
    assert fr.count(key, "spam", 101.0) == 1


def test_heuristic_term_id_for_probation_exists():
    # plugin.py logs probation hits through _heuristic_term, which
    # requires a fixed pseudo-id -- guards against the category being
    # added to _HEURISTIC_IDS but forgotten here (or vice versa).
    from plugins.SpamGuard.plugin import _HEURISTIC_IDS, _heuristic_term
    assert _HEURISTIC_IDS["probation"] == -11
    term = _heuristic_term("probation", "link")
    assert term.id == -11 and term.text == "link"
