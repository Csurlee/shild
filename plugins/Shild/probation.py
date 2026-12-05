"""Pure "doubted joiner" predicate behind SpamGuard probation
(2026-12-05, ISA ISC-42/43).

A joiner Shild LET IN but doubted -- the classifier's own top action is
warn or ban, the fused verdict is warn or ban, or the host's evidence
flags it as a proxy/VPN or datacenter/hosting address -- is handed to
SpamGuard's probation watcher, which observes that user's channel
messages for probation.minutes and only ever logs/relays ("would act"),
never enforces.

This module is deliberately pure (no supybot import, same convention as
heuristics.py/matcher.py elsewhere in the plugins): plugin.py does the
IRC plumbing, this holds the actual rule so tests/test_probation.py can
exercise it without the plugin harness.

The exclusions that make probation safe are structural here, not
convention:

- fused.source "trust" (trusted cloak or services account -- see
  fusion.trusted_bypass) and "ignore" (Shild's own ignoreList -- see
  fusion.ignored_bypass) are never doubtful, full stop;
- fused.degraded is never doubtful (same "degraded is not ground truth"
  rule the rest of the pipeline follows);
- event_type must be "join" -- probation is a newcomer-watch, messages
  from established users are not its business.

SpamGuard's own probation_add() applies the remaining exclusions
(voice+/op-capability/registered/ignored-host) at add time.

The trusted-cloak/services-account exclusion has TWO shapes in
practice, which is why it is checked twice below: a confident
classifier's ban/warn against Tier-0 evidence resolves through
fusion.decide's gate to `allow` with source "classifier+evidence"
(gate_rule "contradicted") -- NOT source "trust" -- so the source check
alone is not enough; the evidence object's own trust_tier/
account_present fields (set on BOTH the synchronous Tier-0 path and
the full worker gather) are the reliable signal. And when
protection.evidence is disabled entirely there is no evidence object
at all, so the raw IRCv3 account tag is checked as the last resort.
"""
from __future__ import annotations

from shildml import evidence as evidence_mod

_DOUBTFUL_ACTIONS = ("warn", "ban")


def doubted(*, event_type: str, classifier_action, fused, evidence,
            account=None) -> bool:
    """True when a JOIN decision means "let in, but doubted".

    `classifier_action` is ClassifierResult.action (or None when no
    classifier result exists); `fused` is the FusedDecision; `evidence`
    is the HostEvidence (or None -- e.g. evidence.enabled off, or the
    synchronous Tier-0 path where geo fields are simply unset);
    `account` is the IRCv3 account tag (or None/"*").
    """
    if event_type != "join" or fused is None or fused.degraded:
        return False
    if fused.source in ("trust", "ignore"):
        return False
    if account and account != "*":
        return False
    if evidence is not None and (
            evidence.trust_tier != evidence_mod.TRUST_NONE
            or evidence.account_present):
        return False
    if classifier_action in _DOUBTFUL_ACTIONS or fused.action in _DOUBTFUL_ACTIONS:
        return True
    return bool(
        evidence is not None
        and (evidence.geo_proxy or evidence.geo_hosting)
    )
