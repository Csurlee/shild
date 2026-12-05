"""Limnoria PluginTestCase tests for Shild.

Kept deliberately scoped to what's meaningfully testable without a live
Ollama connection (supybot-test typically runs with --no-network in CI):
plugin load, the read-only status command, channel enable/disable
gating, and the classifier-confident fast path (synchronous, no network
needed). Full live-Ollama fusion behavior is exercised by
shildml.replay against real shadow_decisions.jsonl data instead (see
that module) and by actual shadow-mode running (M5).
"""
import json
import tempfile
import threading
import time
from pathlib import Path

import numpy as np
import supybot.conf as conf
import supybot.ircdb as ircdb
import supybot.ircutils as ircutils
from supybot import ircmsgs
from supybot.test import ChannelPluginTestCase

from shildml import artifact, devin, features, fusion
from shildml import evidence as evidence_mod

from Shild import enforcement
from Shild.collector import Collector


def _write_dummy_model(path, bias_toward: str = "allow", margin: float = 10.0):
    """A tiny hand-built model that always predicts `bias_toward`,
    regardless of input -- built by setting all weights to zero and a
    fixed bias on the target class, so tests don't depend on any
    particular trained artifact. `margin=10.0` (the default) produces
    near-certain confidence; `margin=0.0` produces a deterministic,
    uniform ~1/n_actions confidence -- useful for a test that needs
    classifier_confident to reliably be False.
    """
    n_actions = len(features.ACTIONS)
    idx = features.ACTION_IDX[bias_toward]
    layer_spec = [
        {"w": np.zeros((64, features.N_FEATURES), dtype="float32"),
         "b": np.zeros(64, dtype="float32"), "act": "relu"},
        {"w": np.zeros((32, 64), dtype="float32"),
         "b": np.zeros(32, dtype="float32"), "act": "relu"},
        {"w": np.zeros((n_actions, 32), dtype="float32"),
         "b": np.array([margin if i == idx else -margin for i in range(n_actions)], dtype="float32"),
         "act": None},
    ]
    artifact.save(path, layer_spec, {
        "trained_at": "test", "train_rows": 0, "label_distribution": {},
        "split_strategy": "none", "val_metrics": {},
    })


class ShildTestCase(ChannelPluginTestCase):
    plugins = ("Shild",)

    def setUp(self):
        self._tmpdir = tempfile.mkdtemp()
        self._model_path = str(Path(self._tmpdir) / "model.npz")
        self._data_path = str(Path(self._tmpdir) / "shadow.jsonl")
        self._moderation_path = str(Path(self._tmpdir) / "observed_moderation.jsonl")
        self._enforcement_path = str(Path(self._tmpdir) / "enforcement.jsonl")
        self._silence_log_path = str(Path(self._tmpdir) / "silence_actions.jsonl")
        self._ban_ids_path = str(Path(self._tmpdir) / "ban_ids.json")
        self._silence_store_path = str(Path(self._tmpdir) / "silences.json")
        self._report_dir = Path(self._tmpdir) / "daily_analysis"
        _write_dummy_model(self._model_path, bias_toward="ban")

        conf.supybot.plugins.Shild.classifier.modelPath.setValue(self._model_path)
        conf.supybot.plugins.Shild.shadowDataPath.setValue(self._data_path)
        conf.supybot.plugins.Shild.moderationLogPath.setValue(self._moderation_path)
        conf.supybot.plugins.Shild.enforcementLogPath.setValue(self._enforcement_path)
        conf.supybot.plugins.Shild.banIdsPath.setValue(self._ban_ids_path)
        conf.supybot.plugins.Shild.pendingUnbansPath.setValue(
            self._ban_ids_path + ".unbans")
        conf.supybot.plugins.Shild.silence.storePath.setValue(self._silence_store_path)
        self._reviews_path = str(Path(self._tmpdir) / "human_reviews.jsonl")
        conf.supybot.plugins.Shild.humanReviewsPath.setValue(self._reviews_path)
        # warnSilenceEnabled/quietCapable (2026-09-04) are globals/network
        # values a handful of tests below set directly -- same cross-test
        # state-leak discipline as ignoreList/decisionCache/relayChannel
        # above: reset here so one test's tweak never leaks into another.
        conf.supybot.plugins.Shild.protection.warnSilenceEnabled.setValue(False)
        conf.supybot.plugins.Shild.devin.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.observeOnlyChannels.setValue([])
        conf.supybot.plugins.Shild.devin.logPath.setValue(
            str(Path(self._tmpdir) / "devin_advice.jsonl"))
        conf.supybot.plugins.Shild.silence.quietCapable.get(":test").setValue(False)
        conf.supybot.plugins.Shild.report.dir.setValue(str(self._report_dir))
        conf.supybot.plugins.Shild.thresholds.classifierAct.setValue(0.5)
        # ignoreList is a global value individual tests below set directly
        # (not via the class-level `config` dict PluginTestCase restores
        # automatically) -- reset it here so no test leaks state into a
        # later one in the same process, same "conf.setValue() inside a
        # test body must be restored somewhere" discipline as CLAUDE.md's
        # documented WebPanel test-leak gotcha.
        conf.supybot.plugins.Shild.ignoreList.setValue([])
        # Same cross-test state-leak discipline as ignoreList above --
        # decisionCache.enabled/ttlSecs are global values a test can set
        # directly; reset to their real defaults here so one test's
        # tweak never leaks into a later one in the same process. The
        # cache's own CONTENTS never leak between tests regardless (a
        # fresh DecisionCache is constructed per plugin instance, i.e.
        # per test, in __init__).
        conf.supybot.plugins.Shild.decisionCache.enabled.setValue(True)
        conf.supybot.plugins.Shild.decisionCache.ttlSecs.setValue(1800.0)
        # Pre-existing latent leak, only now actually tripped: relayChannel
        # is a global (network-scoped) value a handful of tests set
        # directly via .get(":test").setValue(...) and never reset --
        # same class of gotcha as ignoreList/decisionCache above, just not
        # caught until a new test (added same session) happened to run
        # alphabetically after one of them with the leak still live.
        conf.supybot.plugins.Shild.relayChannel.get(":test").setValue("")
        # conf.supybot.networks (2026-08-22) -- read by the new
        # _pin_network_values(), called from every plugin __init__, i.e.
        # every test's setUp() in this whole file. Reset here so a test
        # that explicitly sets it (see the _pin_network_values tests
        # below) can't leak a stale network list into a later test.
        conf.supybot.networks.setValue([])
        # Same story, and the REAL root cause of a failure the relayChannel
        # fix above only partly masked: Shild.enabled for self.channel is
        # channel-scoped and set True by many tests, never reset. Left
        # leaked True, an unrelated test's `getMsg(cmd, frm=<some
        # hostmask>)` synthesizes a JOIN for that sender (Limnoria's own
        # test harness keeps channel state consistent), which -- with
        # `enabled` still true from an earlier test -- runs that synthetic
        # joiner through Shild's FULL evaluation pipeline, producing a
        # real [shadow] relay line and a real shadow_decisions.jsonl
        # write neither test expected. Confirmed live: this is exactly
        # what broke test_shildcheck_requires_owner_capability once a new
        # test (this session) happened to leave `enabled` True right
        # before it in alphabetical run order.
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(False)
        # Protection defaults to safe (killSwitch=True) -- each enforcement
        # test below flips it explicitly rather than relying on the default,
        # so the test itself documents which state it needs.
        # Evidence is exercised separately below (test_trusted_cloak_...),
        # using a cloak host specifically because Tier 0 (cloak trust) is
        # pure/local and resolves synchronously. A bare IP host is
        # deliberately NOT used for that -- Tier 1 evidence requires real
        # DNS/HTTP lookups on the worker thread, which this offline
        # PluginTestCase suite cannot exercise deterministically (see
        # module docstring). The other tests below disable evidence so
        # they keep testing exactly what they say they test: the
        # classifier-confident fast path, synchronous, no network needed.
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        # Telegram alerts (F17): a fake secrets file so __init__ builds a
        # TelegramAlerter (never started -- telegram.enabled stays False
        # here; individual tests install a recorder instead). Same
        # cross-test reset discipline as the values above.
        self._secrets_path = str(Path(self._tmpdir) / "secrets.json")
        Path(self._secrets_path).write_text(json.dumps({
            "telegram_bot_token": "test-token",
            "telegram_chat_id": "424242",
        }))
        conf.supybot.plugins.Shild.secretsPath.setValue(self._secrets_path)
        conf.supybot.plugins.Shild.telegram.enabled.setValue(False)
        conf.supybot.plugins.Shild.telegram.maxPerHour.setValue(20)
        super().setUp()

        # shildstatus/shildreport/shildcheck are owner-only (2026-08-09) --
        # they surface real people's nicks/hosts/reputation data, and
        # shildcheck spends real third-party API budget per call. Grant the
        # default test hostmask (self.prefix, set by super().setUp() above)
        # 'owner' so the functional tests below still exercise the commands'
        # actual behavior; test_*_requires_owner_capability proves the gate
        # itself, using a hostmask that deliberately does NOT get this grant.
        u = ircdb.users.newUser()
        u.name = "test-owner"
        u.addCapability("owner")
        u.addHostmask(self.prefix)
        ircdb.users.setUser(u)

    def test_status_command_replies(self):
        self.assertNotError("shildstatus")

    def test_report_command_no_reports_yet(self):
        self.assertError("shildreport")

    def test_report_command_returns_latest_excerpt(self):
        self._report_dir.mkdir(parents=True)
        (self._report_dir / "2026-08-05-report.md").write_text(
            "# Shild-py daily shadow-mode report -- 2026-08-05\n\nOlder report, should not win.\n"
        )
        (self._report_dir / "2026-08-06-report.md").write_text(
            "# Shild-py daily shadow-mode report -- 2026-08-06\n\n"
            "1,451 join events logged in the last 24h, all resolving to allow.\n"
        )
        m = self.getMsg("shildreport")
        self.assertIn("2026-08-06-report", m.args[1])
        self.assertIn("1,451 join events", m.args[1])
        # shildreport sends TWO separate irc.reply() calls (same pattern as
        # shildstatus) -- the second is already queued, no new command needed.
        m2 = self.irc.takeMsg()
        self.assertIsNotNone(m2, "expected a second reply with the report path")
        self.assertIn("2026-08-06-report.md", m2.args[1])

    def test_report_command_specific_date(self):
        self._report_dir.mkdir(parents=True)
        (self._report_dir / "2026-08-05-report.md").write_text(
            "# report\n\nOlder report content.\n"
        )
        (self._report_dir / "2026-08-06-report.md").write_text(
            "# report\n\nNewer report content.\n"
        )
        m = self.getMsg("shildreport 2026-08-05")
        self.assertIn("Older report content", m.args[1])

    def test_report_command_unknown_date_errors(self):
        self._report_dir.mkdir(parents=True)
        self.assertError("shildreport 2099-01-01")

    def test_report_command_leads_with_flagged_hosts(self):
        """2026-08-10: a report following the structured format (see
        scripts/daily_data_analysis.sh's prompt) gets its '## Flagged
        hosts' lines surfaced first, instead of whatever prose happened
        to come first in the file."""
        self._report_dir.mkdir(parents=True)
        (self._report_dir / "2026-08-10-report.md").write_text(
            "# Shild daily review -- 2026-08-10\n\n"
            "## Flagged hosts\n"
            "- FLAG: 49.36.18.228 (rhy075) -- bare IP, 11 reconnects, consistent high ban score\n"
            "- FLAG: 38.41.185.136 (qqbot) -- self-describing bot nick on a bare IP\n\n"
            "## Volume and health\n"
            "1,114 join events, all resolving to allow.\n"
        )
        m = self.getMsg("shildreport")
        self.assertIn("2 flagged", m.args[1])
        self.assertIn("49.36.18.228 (rhy075)", m.args[1])
        self.assertIn("38.41.185.136 (qqbot)", m.args[1])
        # The unflagged "Volume and health" prose must NOT be what leads.
        self.assertNotIn("1,114 join events", m.args[1])

    def test_report_command_flag_none_shows_nothing_flagged(self):
        self._report_dir.mkdir(parents=True)
        (self._report_dir / "2026-08-10-report.md").write_text(
            "# Shild daily review -- 2026-08-10\n\n"
            "## Flagged hosts\n- FLAG: none\n\n"
            "## Volume and health\nQuiet day.\n"
        )
        m = self.getMsg("shildreport")
        self.assertIn("nothing flagged today", m.args[1])

    def test_report_command_falls_back_for_older_format(self):
        """A report with no '## Flagged hosts' heading at all (the format
        that existed before 2026-08-10, or a malformed run) must fall back
        to the original whole-body excerpt rather than showing nothing."""
        self._report_dir.mkdir(parents=True)
        (self._report_dir / "2026-08-10-report.md").write_text(
            "# Shild-py daily shadow-mode report -- 2026-08-10\n\n"
            "1,451 join events logged in the last 24h, all resolving to allow.\n"
        )
        m = self.getMsg("shildreport")
        self.assertIn("1,451 join events", m.args[1])

    def test_new_report_announced_once_to_relay_channel(self):
        conf.supybot.plugins.Shild.relayChannel.get(":test").setValue(self.channel)
        self._report_dir.mkdir(parents=True)
        (self._report_dir / "2026-08-06-report.md").write_text(
            "# report\n\nSomething worth a look happened today.\n"
        )
        cb = self.irc.getCallback("Shild")
        cb._check_new_report()
        m = self.irc.takeMsg()
        self.assertIsNotNone(m, "expected an announcement on the relay channel")
        self.assertIn("Something worth a look", m.args[1])
        self.assertIn("!shildreport", m.args[1])
        # A second check with no new report must NOT announce again.
        cb._check_new_report()
        self.assertIsNone(self.irc.takeMsg())

    def test_new_report_announcement_leads_with_flagged_hosts(self):
        conf.supybot.plugins.Shild.relayChannel.get(":test").setValue(self.channel)
        self._report_dir.mkdir(parents=True)
        (self._report_dir / "2026-08-10-report.md").write_text(
            "# Shild daily review -- 2026-08-10\n\n"
            "## Flagged hosts\n"
            "- FLAG: 49.36.18.228 (rhy075) -- bare IP, 11 reconnects, consistent high ban score\n\n"
            "## Volume and health\nEverything else looks normal.\n"
        )
        cb = self.irc.getCallback("Shild")
        cb._check_new_report()
        m = self.irc.takeMsg()
        self.assertIsNotNone(m, "expected an announcement on the relay channel")
        self.assertIn("1 flagged", m.args[1])
        self.assertIn("49.36.18.228 (rhy075)", m.args[1])
        self.assertNotIn("Everything else looks normal", m.args[1])

    def test_join_ignored_when_channel_disabled(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(False)
        before = Path(self._data_path).exists()
        self.irc.feedMsg(
            self._make_join("newuser", "~ident", "203.0.113.5", self.channel)
        )
        # No decision record should appear for a disabled channel.
        self.assertEqual(Path(self._data_path).exists(), before)

    def test_join_enabled_channel_confident_classifier_writes_record(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        self.irc.feedMsg(
            self._make_join("newuser2", "~ident", "203.0.113.6", self.channel)
        )
        self.assertTrue(Path(self._data_path).exists(), "expected a shadow decision record to be written")
        lines = Path(self._data_path).read_text().strip().splitlines()
        self.assertEqual(len(lines), 1)
        record = json.loads(lines[-1])
        self.assertEqual(record["fused"]["action"], "ban")
        self.assertEqual(record["fused"]["source"], "classifier")
        self.assertFalse(record["fused"].get("degraded", False))

    def test_trusted_cloak_confident_ban_downgrades_synchronously_without_network(self):
        """Phase 1.5: a registered-account cloak is Tier 0 evidence (pure,
        no I/O) that CONTRADICTS a ban -- see shildml/evidence.py -- so
        the whole thing resolves in the same feedMsg call, no worker
        thread or network access involved, exactly like the plain
        confident-classifier fast path above.
        """
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(True)
        self.irc.feedMsg(
            self._make_join("newuser3", "~ident", "user/alice", self.channel)
        )
        self.assertTrue(Path(self._data_path).exists())
        record = json.loads(Path(self._data_path).read_text().strip().splitlines()[-1])
        self.assertEqual(record["fused_raw"]["action"], "ban")
        self.assertEqual(record["fused"]["action"], "allow")
        self.assertTrue(record["gate"]["applied"])
        self.assertEqual(record["gate"]["rule"], "contradicted")
        self.assertEqual(record["evidence"]["trust_tier"], "registered")

    def test_observe_only_channel_is_never_acted_on(self):
        plugin = self.irc.getCallback("Shild")
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(False)
        conf.supybot.plugins.Shild.protection.warnSilenceEnabled.setValue(True)
        conf.supybot.plugins.Shild.protection.observeOnlyChannels.setValue(
            [f"TEST/{self.channel.upper()}"])
        original = enforcement.is_opped
        enforcement.is_opped = lambda irc, channel: True
        try:
            for action in ("ban", "warn"):
                fused = fusion.FusedDecision(
                    action=action, confidence=0.99, source="classifier", reason="x")
                self.irc.queue.reset()
                for method in (plugin._maybe_enforce, plugin._maybe_silence):
                    method(self.irc, "test", self.channel, "bot1", "~b",
                           "203.0.113.7", fused, None)
                self.assertIsNone(self.irc.takeMsg())
        finally:
            enforcement.is_opped = original
            conf.supybot.plugins.Shild.protection.killSwitch.setValue(True)

    def _ask_devin(self, advice, evidence):
        """Calls the advice hook directly with Devin faked; returns the
        number of runs and the relayed lines."""
        calls = []

        def fake_advise(prompt, **kwargs):
            calls.append(prompt)
            return advice

        original = devin.advise
        devin.advise = fake_advise
        try:
            conf.supybot.plugins.Shild.relayChannel.get(":test").setValue("#advice")
            plugin = self.irc.getCallback("Shild")
            plugin._devin_log = Collector(str(Path(self._tmpdir) / "advice.jsonl"))
            self.irc.queue.reset()
            fused = fusion.FusedDecision(
                action="allow", confidence=0.5, source="classifier", reason="x")
            plugin._maybe_ask_devin(
                self.irc, "test", self.channel, "bot1", "~b", "203.0.113.7",
                None, fused, evidence)
            deadline = time.time() + 3
            while calls and not len(self.irc.queue) and time.time() < deadline:
                time.sleep(0.05)
            time.sleep(0.1)
            sent = []
            while True:
                msg = self.irc.takeMsg()
                if msg is None:
                    break
                sent.append(" ".join(msg.args))
            return len(calls), sent
        finally:
            devin.advise = original

    def test_devin_advice_is_relayed_and_never_enforced(self):
        conf.supybot.plugins.Shild.devin.enabled.setValue(True)
        ev = evidence_mod.HostEvidence(dnsbl_hits=["example.dnsbl"])
        calls, sent = self._ask_devin(devin.Advice(True, "ban", 0.9, "listed"), ev)
        self.assertEqual(calls, 1)
        self.assertTrue(any("[devin-advice]" in line for line in sent), sent)
        self.assertTrue(all(line.startswith("#advice ") for line in sent), sent)

    def _devin_bans(self, armed, evidence, action="ban"):
        conf.supybot.plugins.Shild.devin.enabled.setValue(True)
        conf.supybot.plugins.Shild.devin.banEnabled.setValue(armed)
        plugin = self.irc.getCallback("Shild")
        enforced = []
        plugin._maybe_enforce = lambda *args: enforced.append(args) or True
        try:
            self._ask_devin(devin.Advice(True, action, 0.9, "listed"), evidence)
        finally:
            del plugin._maybe_enforce
            conf.supybot.plugins.Shild.devin.banEnabled.setValue(False)
        return enforced

    def test_devin_bans_only_when_armed_and_rule_met(self):
        due = evidence_mod.HostEvidence(abuseipdb_score=81)
        self.assertEqual(self._devin_bans(False, due), [])
        self.assertEqual(self._devin_bans(True, due, action="warn"), [])
        self.assertEqual(self._devin_bans(
            True, evidence_mod.HostEvidence(geo_hosting=True, abuseipdb_score=10)), [])
        self.assertEqual(self._devin_bans(
            True, evidence_mod.HostEvidence(abuseipdb_score=81, account_present=True)), [])
        enforced = self._devin_bans(True, due)
        self.assertEqual(len(enforced), 1)
        fused = enforced[0][6]
        self.assertEqual((fused.action, fused.source), ("ban", "devin"))

    def test_listed_host_rule_only_when_switched_on(self):
        plugin = self.irc.getCallback("Shild")
        listed = evidence_mod.HostEvidence(dronebl_type="IRC Drone")
        let_in = fusion.FusedDecision(
            action="allow", confidence=0.5, source="classifier", reason="x")
        self.assertIs(plugin._listed_rule("203.0.113.7", let_in, listed), let_in)
        conf.supybot.plugins.Shild.protection.listedHostBan.setValue(True)
        try:
            out = plugin._listed_rule("203.0.113.7", let_in, listed)
            self.assertEqual((out.action, out.gate_rule), ("ban", "listed_host_ban"))
            plugin._is_ignored = lambda host: True
            try:
                self.assertIs(
                    plugin._listed_rule("203.0.113.7", let_in, listed), let_in)
            finally:
                del plugin._is_ignored
        finally:
            conf.supybot.plugins.Shild.protection.listedHostBan.setValue(False)

    def test_devin_not_asked_when_spamguard_already_banned(self):
        conf.supybot.plugins.Shild.devin.enabled.setValue(True)
        ev = evidence_mod.HostEvidence(dnsbl_hits=["example.dnsbl"])
        plugin = self.irc.getCallback("Shild")
        plugin._spamguard_banned = lambda *args: True
        try:
            self.assertEqual(self._ask_devin(None, ev)[0], 0)
        finally:
            del plugin._spamguard_banned

    def test_devin_not_asked_when_disabled_or_host_clean(self):
        flagged = evidence_mod.HostEvidence(dnsbl_hits=["example.dnsbl"])
        self.assertEqual(self._ask_devin(None, flagged)[0], 0)
        conf.supybot.plugins.Shild.devin.enabled.setValue(True)
        self.assertEqual(self._ask_devin(None, evidence_mod.HostEvidence())[0], 0)

    def test_trusted_cloak_bypasses_ollama_when_classifier_not_confident(self):
        """2026-08-06 fix: the Tier 0 trust short-circuit used to only fire
        from a CONFIDENT classifier's ban/warn -- shadow-corpus analysis
        showed the real classifier never reaches that confidence in
        practice, so a trusted cloak always fell through to a full Ollama
        round-trip regardless. Tier 0 trust alone is now conclusive
        whether or not the classifier is confident -- this must also
        resolve synchronously, no worker/network involved, same as the
        confident-classifier case above.
        """
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(True)
        # Overwrite the SAME model file the plugin already loaded --
        # ClassifierWrapper is bound to a fixed path at construction
        # (classifier.py), so changing the modelPath registry value after
        # setUp has no effect; reload_if_needed() picks up the new content
        # via the file's mtime. margin=0.0 gives a deterministic, uniform
        # ~1/3 confidence -- well below any real threshold, guaranteeing
        # classifier_confident is False regardless of what it "predicts".
        _write_dummy_model(self._model_path, bias_toward="ban", margin=0.0)
        self.irc.getCallback("Shild")._classifier.reload_if_needed()
        self.irc.feedMsg(
            self._make_join("newuser5", "~ident", "user/bob", self.channel)
        )
        self.assertTrue(Path(self._data_path).exists())
        record = json.loads(Path(self._data_path).read_text().strip().splitlines()[-1])
        self.assertLess(record["classifier"]["confidence"],
                         conf.supybot.plugins.Shild.thresholds.classifierAct())
        self.assertEqual(record["fused"]["action"], "allow")
        self.assertEqual(record["fused"]["source"], "trust")
        self.assertFalse(record["fused"].get("degraded", False))
        self.assertEqual(record["evidence"]["trust_tier"], "registered")

    def test_kick_by_another_op_is_recorded_with_reason_and_classifier_reading(self):
        """Read-only observation: shild-py has no kick capability at all,
        but a REAL op kicking a REAL user is free ground truth. This must
        be recorded with the kick reason and, since we already saw this
        nick join (so we know their ident/host), a synchronous
        classifier reading at the moment of the kick.
        """
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        # The bot must have seen this nick before (via join/message) for
        # doKick to resolve their identity -- see context.py's identity
        # cache, which exists exactly because irc.state won't have it
        # anymore by the time doKick fires.
        self.irc.feedMsg(self._make_join("baduser", "~bad", "203.0.113.7", self.channel))
        Path(self._data_path).unlink()  # clear the join's own shadow-decision record

        self.irc.feedMsg(self._make_kick(
            actor="RealOp", actor_ident="~op", actor_host="op.example.com",
            channel=self.channel, target_nick="baduser", reason="stop spamming",
        ))

        self.assertTrue(Path(self._moderation_path).exists())
        lines = Path(self._moderation_path).read_text().strip().splitlines()
        self.assertEqual(len(lines), 1)
        record = json.loads(lines[0])
        self.assertEqual(record["event_type"], "kick")
        self.assertEqual(record["actor"]["nick"], "RealOp")
        self.assertEqual(record["target"], {"nick": "baduser", "ident": "~bad", "host": "203.0.113.7"})
        self.assertEqual(record["reason"], "stop spamming")
        # The dummy model is biased toward "ban" -- proves the classifier
        # was actually consulted at kick time, not left None.
        self.assertEqual(record["classifier_at_time"]["action"], "ban")
        # And the kick must NOT have produced a normal shadow-decision
        # record -- observation is a separate, distinct data stream.
        self.assertFalse(Path(self._data_path).exists())

    def test_ban_by_another_op_extracts_host_from_mask(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        self.irc.feedMsg(self._make_ban(
            actor="RealOp", actor_ident="~op", actor_host="op.example.com",
            channel=self.channel, mask="*!*@203.0.113.8",
        ))
        self.assertTrue(Path(self._moderation_path).exists())
        record = json.loads(Path(self._moderation_path).read_text().strip().splitlines()[-1])
        self.assertEqual(record["event_type"], "ban")
        self.assertEqual(record["ban_mask"], "*!*@203.0.113.8")
        self.assertEqual(record["target"]["host"], "203.0.113.8")
        self.assertIsNone(record["classifier_at_time"])

    def test_kick_ignored_when_channel_disabled(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(False)
        self.irc.feedMsg(self._make_kick(
            actor="RealOp", actor_ident="~op", actor_host="op.example.com",
            channel=self.channel, target_nick="baduser", reason="x",
        ))
        self.assertFalse(Path(self._moderation_path).exists())

    # ---- Phase 2: protection mode (real enforcement) ----

    def test_enforcement_fires_when_opped_and_kill_switch_off(self):
        """The one path where Shild is allowed to actually act: it holds
        real op AND the kill switch has been deliberately turned off.
        The dummy model is biased toward "ban" and evidence is disabled,
        so the raw and gated decisions are both "ban" -- confirms
        _maybe_enforce reads the same `fused` decision the shadow log did.
        """
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(False)
        self._grant_op(self.channel)

        self.irc.feedMsg(self._make_join("baduser", "~bad", "203.0.113.7", self.channel))

        kick_or_ban = [m for m in self._queued() if m.command in ("KICK", "MODE")]
        kicks = [m for m in kick_or_ban if m.command == "KICK"]
        bans = [m for m in kick_or_ban if m.command == "MODE" and m.args[1] == "+b"]
        self.assertEqual(len(kicks), 1, "expected a real KICK to be queued")
        self.assertEqual(len(bans), 1, "expected a real MODE +b to be queued")
        self.assertEqual(kicks[0].args[1], "baduser")
        self.assertEqual(bans[0].args[2], "*!*@203.0.113.7")

        self.assertTrue(Path(self._enforcement_path).exists())
        record = json.loads(Path(self._enforcement_path).read_text().strip().splitlines()[-1])
        self.assertEqual(record["target"]["host"], "203.0.113.7")
        self.assertEqual(record["fused_decision"]["action"], "ban")

        # 2026-08-11: short, adaptive kick message with a permanent id,
        # not the old verbose fused.reason dump.
        self.assertEqual(record["id"], 1)
        kick_reason = kicks[0].args[2]
        self.assertTrue(kick_reason.startswith("SHILD: 203.0.113.7 "))
        self.assertIn("(score:", kick_reason)
        self.assertIn("[ID: 1]", kick_reason)
        self.assertEqual(record["reason"], kick_reason)

    def _ban_once(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(False)
        self._grant_op(self.channel)
        self.irc.feedMsg(self._make_join("baduser", "~bad", "203.0.113.7", self.channel))
        self._queued()

    def _reviews(self):
        return [json.loads(line)
                for line in Path(self._reviews_path).read_text().splitlines()]

    def _logged_join(self, action="allow", host="203.0.113.50"):
        with open(conf.supybot.plugins.Shild.shadowDataPath(), "a") as handle:
            handle.write(json.dumps({
                "ts": 1234.5, "event_type": "join", "network": "test",
                "channel": self.channel, "nick": "Missed", "ident": "~m",
                "host": host, "fused": {"action": action}}) + "\n")

    def _miss(self, text):
        self._queued()
        self.irc.feedMsg(ircmsgs.privmsg(
            self.irc.nick, text, prefix=self.prefix))
        return self._queued()

    def test_shildmiss_only_marks(self):
        self._logged_join()
        sent = self._miss("shildmiss missed")
        self.assertIn("Nothing banned", " ".join(m.args[-1] for m in sent))
        self.assertEqual([m for m in sent if m.command in ("MODE", "KICK")], [])
        mark = self._reviews()[-1]
        self.assertEqual(
            (mark["kind"], mark["verdict"], mark["target_ts"], mark["host"],
             mark["original_fused_action"]),
            ("allow_review", "ban", 1234.5, "203.0.113.50", "allow"))

    def test_shildmiss_ban_needs_the_nick_still_there(self):
        self._logged_join()
        sent = self._miss("shildmiss Missed ban")
        self.assertIn("no longer in", " ".join(m.args[-1] for m in sent))
        self.assertEqual([m for m in sent if m.command in ("MODE", "KICK")], [])

    def test_shildmiss_skips_a_join_already_banned(self):
        self._logged_join(action="ban")
        before = Path(self._reviews_path)
        sent = self._miss("shildmiss Missed")
        self.assertIn("already decided", " ".join(m.args[-1] for m in sent))
        self.assertFalse(before.exists() and before.read_text())

    def test_shildreview_wrong_unbans_and_ignores(self):
        self._ban_once()
        self.irc.feedMsg(ircmsgs.privmsg(
            self.irc.nick, "shildreview 1 wrong a friend", prefix=self.prefix))
        sent = self._queued()
        unbans = [m for m in sent if m.command == "MODE" and m.args[1] == "-b"]
        self.assertEqual([m.args[2] for m in unbans], ["*!*@203.0.113.7"])
        self.assertIn("unban sent", " ".join(m.args[-1] for m in sent))
        self.assertIn("203.0.113.7", conf.supybot.plugins.Shild.ignoreList())
        self.assertEqual(len(self.irc.getCallback("Shild")._unbans), 0)
        review = self._reviews()[0]
        self.assertEqual((review["verdict"], review["ban_id"], review["note"]),
                         ("allow", 1, "a friend"))

    def test_shildreview_wrong_without_op_keeps_the_unban(self):
        self._ban_once()
        self.irc.state.channels[self.channel].ops.discard(self.irc.nick)
        self.irc.feedMsg(ircmsgs.privmsg(
            self.irc.nick, "shildreview 1 wrong", prefix=self.prefix))
        self.assertIn("retrying", " ".join(m.args[-1] for m in self._queued()))
        self.assertEqual(len(self.irc.getCallback("Shild")._unbans), 1)

    def test_shildreview_right_only_records(self):
        self._ban_once()
        self.irc.feedMsg(ircmsgs.privmsg(
            self.irc.nick, "shildreview 1 right", prefix=self.prefix))
        self.assertFalse([m for m in self._queued()
                          if m.command == "MODE" and m.args[1] == "-b"])
        self.assertEqual(self._reviews()[0]["verdict"], "ban")
        self.assertEqual(conf.supybot.plugins.Shild.ignoreList(), [])

    def test_shildreview_unknown_id(self):
        self.assertRegexp("shildreview 99 wrong", "No Shild ban with ID 99")
        self.assertFalse(Path(self._reviews_path).exists())

    def test_shildreview_second_verdict_refused(self):
        # One verdict per ban, shared by both front doors -- a second
        # shildreview (or a stale panel page's second click) must not
        # double-record or re-run the wrong-side effects.
        self._ban_once()
        self.irc.feedMsg(ircmsgs.privmsg(
            self.irc.nick, "shildreview 1 right", prefix=self.prefix))
        self.irc.feedMsg(ircmsgs.privmsg(
            self.irc.nick, "shildreview 1 wrong", prefix=self.prefix))
        # _queued() reads the outgoing queue without dequeuing (see its
        # docstring) -- the KICK/MODE +b from _ban_once are still in it,
        # so assertRegexp's takeMsg would grab one of those instead of
        # the reply. Scan the PRIVMSG/NOTICE texts directly instead.
        replies = " ".join(
            m.args[-1] for m in self._queued()
            if m.command in ("PRIVMSG", "NOTICE"))
        self.assertIn("already has a verdict", replies)
        reviews = self._reviews()
        self.assertEqual(len(reviews), 1)
        self.assertEqual(reviews[0]["verdict"], "ban")
        # The refused "wrong" must not have touched the ignore list.
        self.assertEqual(conf.supybot.plugins.Shild.ignoreList(), [])

    def test_enforcement_ban_ids_increment_across_separate_bans(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(False)
        self._grant_op(self.channel)

        self.irc.feedMsg(self._make_join("baduser1", "~bad", "203.0.113.8", self.channel))
        self.irc.feedMsg(self._make_join("baduser2", "~bad", "203.0.113.9", self.channel))

        kicks = [m for m in self._queued() if m.command == "KICK"]
        self.assertEqual(len(kicks), 2)
        self.assertIn("[ID: 1]", kicks[0].args[2])
        self.assertIn("[ID: 2]", kicks[1].args[2])

    def test_enforcement_suppressed_by_kill_switch_even_when_opped(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(True)  # explicit, matches default
        self._grant_op(self.channel)

        self.irc.feedMsg(self._make_join("baduser2", "~bad", "203.0.113.10", self.channel))

        kicks = [m for m in self._queued() if m.command == "KICK"]
        self.assertEqual(kicks, [], "kill switch must suppress enforcement even when opped")
        self.assertFalse(Path(self._enforcement_path).exists())
        # Shadow logging must still have happened -- protection state never
        # affects the unconditional shadow log.
        self.assertTrue(Path(self._data_path).exists())

    def test_enforcement_suppressed_when_not_opped(self):
        # This class (ShildTestCase, plugins=("Shild",)) doubles as the
        # "UndernetX not loaded at all" proof for the 2026-08-16 X-routed
        # enforcement fallback: irc.getCallback("UndernetX") returns None
        # here unconditionally, so _x_fallback() always returns None too,
        # and behavior is exactly what it was before that feature existed
        # -- no action, no error. See ShildXFallbackTestCase (below, a
        # separate plugins=("Shild", "UndernetX") class) for the cases
        # where UndernetX IS loaded.
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(False)
        # Deliberately NOT granting op here.

        self.irc.feedMsg(self._make_join("baduser3", "~bad", "203.0.113.11", self.channel))

        kicks = [m for m in self._queued() if m.command == "KICK"]
        self.assertEqual(kicks, [], "must never enforce without real op status")
        self.assertFalse(Path(self._enforcement_path).exists())

    def test_warn_verdict_never_enforces_even_when_opped(self):
        # The plugin's ClassifierWrapper is bound to self._model_path at
        # __init__ time (its reload() checks THIS path's mtime, not
        # whatever the registry says afterward -- see shildml/infer.py),
        # so switching bias means overwriting that same file and forcing
        # a reload, not repointing modelPath to a different file.
        _write_dummy_model(self._model_path, bias_toward="warn")
        self.irc.getCallback("Shild")._classifier.reload_if_needed()
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(False)
        self._grant_op(self.channel)

        self.irc.feedMsg(self._make_join("borderline", "~b", "203.0.113.12", self.channel))

        kicks = [m for m in self._queued() if m.command == "KICK"]
        self.assertEqual(kicks, [], "warn verdicts must never trigger real enforcement")
        self.assertFalse(Path(self._enforcement_path).exists())

    # ---- warn-tier silence (2026-09-04) ----

    def test_warn_silence_disarmed_by_default_takes_no_action(self):
        _write_dummy_model(self._model_path, bias_toward="warn")
        self.irc.getCallback("Shild")._classifier.reload_if_needed()
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        # warnSilenceEnabled left at its default (False) deliberately.
        self._grant_op(self.channel)

        self.irc.feedMsg(self._make_join("noaction", "~n", "203.0.113.20", self.channel))

        modes = [m for m in self._queued() if m.command == "MODE"]
        self.assertEqual(modes, [], "warn-tier silence must ship disarmed")

    def test_warn_silence_quiets_when_armed_opped_and_quiet_capable(self):
        _write_dummy_model(self._model_path, bias_toward="warn")
        self.irc.getCallback("Shild")._classifier.reload_if_needed()
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.warnSilenceEnabled.setValue(True)
        conf.supybot.plugins.Shild.silence.quietCapable.get(":test").setValue(True)
        self._grant_op(self.channel)

        self.irc.feedMsg(self._make_join("aop", "~olmec", "203.0.113.21", self.channel))

        modes = [m for m in self._queued() if m.command == "MODE"]
        self.assertEqual(len(modes), 1, "expected exactly one real MODE")
        self.assertEqual(modes[0].args[1], "+q")
        self.assertEqual(modes[0].args[2], "*!*@203.0.113.21")
        kicks = [m for m in self._queued() if m.command == "KICK"]
        self.assertEqual(kicks, [], "silence must NEVER kick")

        notices = [m for m in self._queued() if m.command == "NOTICE" and m.args[0] == "aop"]
        self.assertEqual(len(notices), 1)
        self.assertIn("verify ", notices[0].args[1])

        record = self.irc.getCallback("Shild")._silences.get("test", self.channel, "203.0.113.21")
        self.assertIsNotNone(record)
        self.assertEqual(record.mode_char, "q")

    def test_warn_silence_falls_back_to_ban_without_kick_when_not_quiet_capable(self):
        _write_dummy_model(self._model_path, bias_toward="warn")
        self.irc.getCallback("Shild")._classifier.reload_if_needed()
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.warnSilenceEnabled.setValue(True)
        # quietCapable left at its default (False) -- e.g. Undernet's ircu.
        self._grant_op(self.channel)

        self.irc.feedMsg(self._make_join("nomute", "~n", "203.0.113.22", self.channel))

        modes = [m for m in self._queued() if m.command == "MODE"]
        self.assertEqual(len(modes), 1)
        self.assertEqual(modes[0].args[1], "+b")
        kicks = [m for m in self._queued() if m.command == "KICK"]
        self.assertEqual(kicks, [], "the ircu fallback must still never kick")

    def test_warn_silence_not_opped_does_nothing(self):
        _write_dummy_model(self._model_path, bias_toward="warn")
        self.irc.getCallback("Shild")._classifier.reload_if_needed()
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.warnSilenceEnabled.setValue(True)
        # Deliberately NOT granting op.

        self.irc.feedMsg(self._make_join("unmoderated", "~u", "203.0.113.23", self.channel))

        self.assertEqual([m for m in self._queued() if m.command == "MODE"], [])

    def test_warn_silence_does_not_reset_on_repeat_warn(self):
        _write_dummy_model(self._model_path, bias_toward="warn")
        self.irc.getCallback("Shild")._classifier.reload_if_needed()
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.warnSilenceEnabled.setValue(True)
        conf.supybot.plugins.Shild.silence.quietCapable.get(":test").setValue(True)
        conf.supybot.plugins.Shild.decisionCache.enabled.setValue(False)
        self._grant_op(self.channel)

        self.irc.feedMsg(self._make_join("repeat", "~r", "203.0.113.24", self.channel))
        self.irc.feedMsg(self._make_join("repeat", "~r", "203.0.113.24", self.channel))

        modes = [m for m in self._queued() if m.command == "MODE"]
        self.assertEqual(len(modes), 1, "a repeat warn for an already-silenced host must not "
                                         "re-fire or reset the verify code")

    def test_verify_correct_code_lifts_the_silence(self):
        _write_dummy_model(self._model_path, bias_toward="warn")
        self.irc.getCallback("Shild")._classifier.reload_if_needed()
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.warnSilenceEnabled.setValue(True)
        conf.supybot.plugins.Shild.silence.quietCapable.get(":test").setValue(True)
        self._grant_op(self.channel)

        self.irc.feedMsg(self._make_join("aop", "~olmec", "203.0.113.25", self.channel))
        cb = self.irc.getCallback("Shild")
        record = cb._silences.get("test", self.channel, "203.0.113.25")
        self.assertIsNotNone(record)

        sent = self._pm_verify(record.code, "aop!~olmec@203.0.113.25")
        self.assertIn("Verified", self._replies(sent))

        unmutes = [m for m in sent if m.command == "MODE" and m.args[1] == "-q"]
        self.assertEqual(len(unmutes), 1)
        self.assertIsNone(cb._silences.get("test", self.channel, "203.0.113.25"))

    def _pm_verify(self, code, frm):
        """Sends `verify <code>` by PM and returns everything the bot queued
        in response. Clears the queue first: _queued() only peeks, so the
        earlier silence's own MODE/NOTICE would otherwise still be there.
        """
        from supybot import ircmsgs
        self.irc.queue.reset()
        self.irc.feedMsg(ircmsgs.privmsg(self.irc.nick, f"verify {code}", prefix=frm))
        return self._queued()

    def _replies(self, queued):
        return " ".join(m.args[1] for m in queued if m.command in ("PRIVMSG", "NOTICE"))

    def _silence_then_deop(self, host):
        _write_dummy_model(self._model_path, bias_toward="warn")
        self.irc.getCallback("Shild")._classifier.reload_if_needed()
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.warnSilenceEnabled.setValue(True)
        conf.supybot.plugins.Shild.silence.quietCapable.get(":test").setValue(True)
        self._grant_op(self.channel)

        self.irc.feedMsg(self._make_join("aop", "~olmec", host, self.channel))
        cb = self.irc.getCallback("Shild")
        record = cb._silences.get("test", self.channel, host)
        self.assertIsNotNone(record)
        self.irc.queue.reset()
        self.irc.state.channels[self.channel].ops.discard(self.irc.nick)
        return cb, record

    def test_verify_without_op_keeps_the_record(self):
        cb, record = self._silence_then_deop("203.0.113.29")

        sent = self._pm_verify(record.code, "aop!~olmec@203.0.113.29")
        self.assertIn("don't currently have op", self._replies(sent))
        self.assertEqual([m for m in sent if m.command == "MODE"], [])
        self.assertIsNotNone(cb._silences.get("test", self.channel, "203.0.113.29"))

    def test_expiry_sweep_waits_for_op_before_lifting(self):
        cb, record = self._silence_then_deop("203.0.113.30")
        record.expires_at = 0.0

        cb._sweep_expired_silences()
        self.assertEqual([m for m in self._queued() if m.command == "MODE"], [])
        self.assertIsNotNone(cb._silences.get("test", self.channel, "203.0.113.30"))

        self._grant_op(self.channel)
        self.irc.queue.reset()
        cb._sweep_expired_silences()
        unmutes = [m for m in self._queued() if m.command == "MODE" and m.args[1] == "-q"]
        self.assertEqual(len(unmutes), 1)
        self.assertIsNone(cb._silences.get("test", self.channel, "203.0.113.30"))

    def test_verify_wrong_code_does_not_lift_anything(self):
        _write_dummy_model(self._model_path, bias_toward="warn")
        self.irc.getCallback("Shild")._classifier.reload_if_needed()
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.warnSilenceEnabled.setValue(True)
        conf.supybot.plugins.Shild.silence.quietCapable.get(":test").setValue(True)
        self._grant_op(self.channel)

        self.irc.feedMsg(self._make_join("aop", "~olmec", "203.0.113.26", self.channel))
        cb = self.irc.getCallback("Shild")
        self.assertIsNotNone(cb._silences.get("test", self.channel, "203.0.113.26"))

        sent = self._pm_verify("WRONG1", "aop!~olmec@203.0.113.26")
        self.assertIn("No matching", self._replies(sent))
        self.assertIsNotNone(cb._silences.get("test", self.channel, "203.0.113.26"))

    def test_verify_correct_code_wrong_host_does_not_lift(self):
        _write_dummy_model(self._model_path, bias_toward="warn")
        self.irc.getCallback("Shild")._classifier.reload_if_needed()
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.warnSilenceEnabled.setValue(True)
        conf.supybot.plugins.Shild.silence.quietCapable.get(":test").setValue(True)
        self._grant_op(self.channel)

        self.irc.feedMsg(self._make_join("aop", "~olmec", "203.0.113.27", self.channel))
        cb = self.irc.getCallback("Shild")
        record = cb._silences.get("test", self.channel, "203.0.113.27")
        self.assertIsNotNone(record)

        # Same code, but from a DIFFERENT host -- must not be accepted.
        sent = self._pm_verify(record.code, "impostor!~i@203.0.113.99")
        self.assertIn("No matching", self._replies(sent))
        self.assertIsNotNone(cb._silences.get("test", self.channel, "203.0.113.27"))

    def test_verify_must_be_sent_privately(self):
        _write_dummy_model(self._model_path, bias_toward="warn")
        self.irc.getCallback("Shild")._classifier.reload_if_needed()
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.warnSilenceEnabled.setValue(True)
        conf.supybot.plugins.Shild.silence.quietCapable.get(":test").setValue(True)
        self._grant_op(self.channel)

        self.irc.feedMsg(self._make_join("aop", "~olmec", "203.0.113.28", self.channel))
        cb = self.irc.getCallback("Shild")
        record = cb._silences.get("test", self.channel, "203.0.113.28")
        self.assertIsNotNone(record)

        self.irc.queue.reset()
        m = self.getMsg(f"verify {record.code}", frm="aop!~olmec@203.0.113.28")
        self.assertIn("Error", m.args[1])
        self.assertIsNotNone(cb._silences.get("test", self.channel, "203.0.113.28"))

    # ---- decision cache (2026-08-16): repeat joins from the same host ----

    def test_decision_cache_skips_second_shadow_record_for_same_host(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)

        self.irc.feedMsg(self._make_join("flapper", "~f", "203.0.113.70", self.channel))
        self.irc.feedMsg(self._make_join("flapper", "~f", "203.0.113.70", self.channel))

        records = Path(self._data_path).read_text().strip().splitlines()
        self.assertEqual(len(records), 1, "a repeat join from the same host must not re-decide")

    def test_decision_cache_scoped_by_host_not_nick(self):
        """The real incident this fixes: a reconnecting client, not
        necessarily even the same nick each time -- caching is keyed by
        host alone (see decision_cache.py's module docstring)."""
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)

        self.irc.feedMsg(self._make_join("flapper1", "~f", "203.0.113.71", self.channel))
        self.irc.feedMsg(self._make_join("flapper2", "~f", "203.0.113.71", self.channel))

        records = Path(self._data_path).read_text().strip().splitlines()
        self.assertEqual(len(records), 1)

    def test_decision_cache_does_not_relay_a_second_time(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.relayChannel.get(":test").setValue(self.channel)

        self.irc.feedMsg(self._make_join("flapper", "~f", "203.0.113.72", self.channel))
        first_relay = self.irc.takeMsg()
        self.assertIsNotNone(first_relay, "expected the first join's [shadow] relay line")

        self.irc.feedMsg(self._make_join("flapper", "~f", "203.0.113.72", self.channel))
        second_relay = self.irc.takeMsg()
        self.assertIsNone(second_relay, "a cache hit must not relay again")

    def test_decision_cache_different_host_still_gets_its_own_decision(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)

        self.irc.feedMsg(self._make_join("usera", "~a", "203.0.113.73", self.channel))
        self.irc.feedMsg(self._make_join("userb", "~b", "203.0.113.74", self.channel))

        records = Path(self._data_path).read_text().strip().splitlines()
        self.assertEqual(len(records), 2, "a genuinely different host must not hit the cache")

    def test_decision_cache_skips_repeat_messages_from_same_host_not_just_joins(self):
        """The real report this was built from: a host that stays JOINED
        and just keeps sending messages (never parting/rejoining) was
        getting a full fresh evaluation on every single message.
        doJoin/doPrivmsg both funnel into the same _handle_event, so the
        cache check applies identically to both event types -- proven
        directly here rather than assumed."""
        from supybot import ircmsgs
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.messageAnalysis.get(self.channel).setValue(True)

        def _msg(text):
            return ircmsgs.privmsg(self.channel, text,
                                    prefix="chatty!~c@203.0.113.77")

        self.irc.feedMsg(_msg("first message"))
        for i in range(10):
            self.irc.feedMsg(_msg(f"message number {i}"))

        records = Path(self._data_path).read_text().strip().splitlines()
        self.assertEqual(len(records), 1,
                          "repeat MESSAGES (no join at all) from the same host must "
                          "not each re-decide -- only the first one should")

    def test_decision_cache_disabled_reevaluates_every_time(self):
        conf.supybot.plugins.Shild.decisionCache.enabled.setValue(False)
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)

        self.irc.feedMsg(self._make_join("flapper", "~f", "203.0.113.75", self.channel))
        self.irc.feedMsg(self._make_join("flapper", "~f", "203.0.113.75", self.channel))

        records = Path(self._data_path).read_text().strip().splitlines()
        self.assertEqual(len(records), 2, "decisionCache.enabled=False must re-decide every time")

    def test_decision_cache_still_enforces_on_repeat_if_newly_eligible(self):
        """Being cached is about not RE-DECIDING, never about suppressing
        real protection once it becomes eligible -- op status or the
        kill switch can change between the two joins."""
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(True)  # armed OFF later

        self.irc.feedMsg(self._make_join("flapper", "~f", "203.0.113.76", self.channel))
        self.assertEqual([m for m in self._queued() if m.command == "KICK"], [],
                          "sanity: not yet armed, must not have enforced on the first join")

        conf.supybot.plugins.Shild.protection.killSwitch.setValue(False)
        self._grant_op(self.channel)
        self.irc.feedMsg(self._make_join("flapper", "~f", "203.0.113.76", self.channel))

        kicks = [m for m in self._queued() if m.command == "KICK"]
        self.assertEqual(len(kicks), 1,
                          "a cache hit must still enforce once newly eligible")
        # And still only ONE shadow record overall -- the second join was
        # a cache hit, not a fresh decision.
        records = Path(self._data_path).read_text().strip().splitlines()
        self.assertEqual(len(records), 1)

    # ---- decision cache in-flight tracking (2026-08-16, real second
    # incident: a burst of near-simultaneous events for the same host,
    # arriving before the FIRST one's own worker evaluation has resolved
    # -- see decision_cache.py's module docstring for the confirmed-live
    # root cause. These tests seed the real DecisionCache's in-flight
    # state directly (same "seed the real object, don't mock" pattern
    # already used elsewhere) rather than trying to race a real worker
    # thread, matching this suite's own stated policy of never
    # exercising real Tier 1-3 network lookups. ----

    def test_event_dropped_entirely_while_host_is_in_flight(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        cb = self.irc.getCallback("Shild")
        cb._decision_cache.mark_in_flight("test", "203.0.113.80")

        self.irc.feedMsg(self._make_join("flapper", "~f", "203.0.113.80", self.channel))

        self.assertFalse(Path(self._data_path).exists(),
                          "an event for an in-flight host must produce no shadow record at all")

    def test_event_for_a_different_host_is_unaffected_by_another_hosts_in_flight_marker(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        cb = self.irc.getCallback("Shild")
        cb._decision_cache.mark_in_flight("test", "203.0.113.81")

        self.irc.feedMsg(self._make_join("someoneelse", "~s", "203.0.113.82", self.channel))

        self.assertTrue(Path(self._data_path).exists(),
                         "a different, non-in-flight host must still be evaluated normally")

    def test_event_proceeds_normally_once_in_flight_marker_is_cleared(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        cb = self.irc.getCallback("Shild")
        cb._decision_cache.mark_in_flight("test", "203.0.113.83")
        cb._decision_cache.clear_in_flight("test", "203.0.113.83")

        self.irc.feedMsg(self._make_join("flapper", "~f", "203.0.113.83", self.channel))

        self.assertTrue(Path(self._data_path).exists(),
                         "clearing the in-flight marker must let the next event through")

    def test_synchronous_fast_path_never_leaves_a_host_marked_in_flight(self):
        """The classifier-confident/evidence-disabled fast path used
        throughout this test class never calls mark_in_flight itself
        (only the worker-dispatch site does, in _handle_event) -- confirm
        a completely ordinary join leaves nothing behind for a later
        event to trip over."""
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        cb = self.irc.getCallback("Shild")

        self.irc.feedMsg(self._make_join("flapper", "~f", "203.0.113.84", self.channel))

        self.assertFalse(cb._decision_cache.is_in_flight("test", "203.0.113.84"))

    # ---- !shildcheck ----

    def test_shildcheck_by_host_uses_shadow_manual_tag_and_writes_nothing(self):
        # evidence.enabled=False (setUp default) + bias_toward="ban" from
        # setUp's dummy model -> classifier-confident fast path, entirely
        # synchronous, no worker/network involved.
        m = self.getMsg("shildcheck 203.0.113.50")
        self.assertIn("[shadow-manual] checking 203.0.113.50", m.args[1])
        m2 = self.irc.takeMsg()
        self.assertIsNotNone(m2, "expected a second message with the decision")
        self.assertIn("[shadow-manual] ", m2.args[1])
        self.assertIn("BAN", m2.args[1])
        self.assertIn("203.0.113.50", m2.args[1])
        self.assertIn("via classifier", m2.args[1])
        # The whole point: a manual check must never look like a real
        # decision to anything reading shadow_decisions.jsonl for training.
        self.assertFalse(Path(self._data_path).exists(),
                          "!shildcheck must never write a shadow decision record")

    def test_shildcheck_resolves_known_nick_via_context_store(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        self.irc.feedMsg(
            self._make_join("knownuser", "~kid", "203.0.113.51", self.channel)
        )
        # The join itself wrote exactly one real record -- shildcheck
        # below must not add a second one.
        self.assertEqual(
            len(Path(self._data_path).read_text().strip().splitlines()), 1)
        # Drain whatever the join itself queued (e.g. a [shadow] relay
        # line, if an earlier test in this process left relayChannel
        # set) so it can't be mistaken for shildcheck's own reply below.
        while self.irc.takeMsg() is not None:
            pass

        m = self.getMsg("shildcheck knownuser")
        self.assertIn("knownuser ~kid@203.0.113.51", m.args[1])
        m2 = self.irc.takeMsg()
        self.assertIn("BAN", m2.args[1])
        self.assertIn("knownuser (~kid@203.0.113.51)", m2.args[1])

        self.assertEqual(
            len(Path(self._data_path).read_text().strip().splitlines()), 1,
            "!shildcheck must not add a second shadow decision record")

    def test_shildcheck_shows_nick_history_for_a_host_with_prior_aliases(self):
        """2026-08-16: ban-evasion detection -- a host that's connected
        under multiple nicks shows the OTHER ones (not the one currently
        being checked) as a separate reply line."""
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        self.irc.feedMsg(self._make_join("evader1", "~e", "203.0.113.60", self.channel))
        while self.irc.takeMsg() is not None:
            pass
        self.irc.feedMsg(self._make_join("evader2", "~e", "203.0.113.60", self.channel))
        while self.irc.takeMsg() is not None:
            pass

        m = self.getMsg("shildcheck evader2")
        self.assertIn("evader2 ~e@203.0.113.60", m.args[1])
        m2 = self.irc.takeMsg()
        self.assertIn("also seen as: evader1", m2.args[1])

    def test_shildcheck_no_history_line_when_host_has_no_prior_aliases(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        self.irc.feedMsg(self._make_join("onlyme", "~o", "203.0.113.61", self.channel))
        while self.irc.takeMsg() is not None:
            pass

        m = self.getMsg("shildcheck onlyme")
        self.assertIn("onlyme ~o@203.0.113.61", m.args[1])
        m2 = self.irc.takeMsg()
        self.assertNotIn("also seen as", m2.args[1])

    def test_shildcheck_resolves_connected_nick_via_irc_state_when_unanalyzed(self):
        # Channel disabled -- doJoin never reaches _handle_event, so
        # ContextStore's identity cache never learns about this nick.
        # Limnoria's own IrcState still tracks the join regardless (state
        # updates are independent of any plugin's enable/disable), which
        # is the fallback path being exercised here.
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(False)
        self.irc.feedMsg(
            self._make_join("unanalyzed", "~u", "203.0.113.52", self.channel)
        )
        self.assertFalse(Path(self._data_path).exists(),
                          "sanity: analysis really was off for this join")

        m = self.getMsg("shildcheck unanalyzed")
        self.assertIn("unanalyzed ~u@203.0.113.52", m.args[1])
        m2 = self.irc.takeMsg()
        self.assertIn("BAN", m2.args[1])
        self.assertIn("unanalyzed (~u@203.0.113.52)", m2.args[1])

    def test_shildcheck_unknown_nick_not_host_shaped_errors(self):
        self.assertError("shildcheck totallyUnknownNick")

    def test_shildcheck_shows_evidence_line_for_trusted_cloak(self):
        """2026-08-14 fix: a real user asked "where is the rest" after a
        !shildcheck on a bare IP replied with just a bare ALLOW/reason and
        no evidence detail at all, even though a real lookup had run. The
        decision line's own reason text only ever embeds evidence when the
        gate/escalation changes the action -- a plain, un-escalated allow
        (e.g. a contradicted ban, like here) never did. This must now
        always show a separate evidence line, since evidence really was
        gathered (the trusted cloak, Tier 0)."""
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(True)
        self.irc.feedMsg(
            self._make_join("trustednick", "~kid", "user/carol", self.channel)
        )
        while self.irc.takeMsg() is not None:
            pass

        m = self.getMsg("shildcheck trustednick")
        self.assertIn("[shadow-manual] checking", m.args[1])
        m2 = self.irc.takeMsg()
        self.assertIn("ALLOW", m2.args[1])
        m3 = self.irc.takeMsg()
        self.assertIsNotNone(
            m3, "expected a third message with the gathered evidence")
        self.assertIn("[shadow-manual] evidence:", m3.args[1])
        self.assertIn("user/carol", m3.args[1])

    def test_shildcheck_decision_line_colors_ban_bold_red(self):
        # bias_toward="ban" from setUp's dummy model -> classifier-confident
        # ban, entirely synchronous. The action word must be both bold and
        # mIRC-red (a plain "warn" is green -- see the next test) so BAN
        # visually stands out as the more severe verdict on IRC.
        self.getMsg("shildcheck 203.0.113.60")
        m2 = self.irc.takeMsg()
        expected = ircutils.bold(ircutils.mircColor("BAN", "red"))
        self.assertIn(expected, m2.args[1])

    def test_shildcheck_decision_line_colors_warn_plain_green(self):
        # See test_warn_verdict_never_enforces_even_when_opped above for why
        # this overwrites self._model_path + reload_if_needed() rather than
        # just repointing the modelPath registry value.
        _write_dummy_model(self._model_path, bias_toward="warn")
        self.irc.getCallback("Shild")._classifier.reload_if_needed()
        self.getMsg("shildcheck 203.0.113.61")
        m2 = self.irc.takeMsg()
        expected = ircutils.mircColor("WARN", "green")
        self.assertIn(expected, m2.args[1])
        self.assertNotIn(ircutils.bold(expected), m2.args[1])

    def test_shildcheck_never_enforces_even_with_op_and_kill_switch_off(self):
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(False)
        self._grant_op(self.channel)

        self.getMsg("shildcheck 203.0.113.53")
        self.irc.takeMsg()  # the decision line

        kicks = [m for m in self._queued() if m.command == "KICK"]
        bans = [m for m in self._queued() if m.command == "MODE"]
        self.assertEqual(kicks, [], "!shildcheck must never enforce, regardless of op/kill switch")
        self.assertEqual(bans, [], "!shildcheck must never enforce, regardless of op/kill switch")
        self.assertFalse(Path(self._enforcement_path).exists())

    # ---- ignore list (2026-08-10) ----

    def test_ignored_host_join_resolves_to_allow_with_ignored_label_quality(self):
        # bias_toward="ban" from setUp's dummy model -- without the
        # ignore list this join would confidently resolve to BAN (see
        # test_join_enabled_channel_confident_classifier_writes_record
        # above). Proves the ignore list overrides that entirely.
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.ignoreList.setValue(["203.0.113.70"])

        self.irc.feedMsg(self._make_join("myotherbot", "~bot", "203.0.113.70", self.channel))

        record = json.loads(Path(self._data_path).read_text().strip().splitlines()[-1])
        self.assertEqual(record["fused"]["action"], "allow")
        self.assertEqual(record["fused"]["source"], "ignore")
        self.assertEqual(record["label_quality"], "ignored")
        # classifier_result is still recorded (informational), just not used.
        self.assertEqual(record["classifier"]["action"], "ban")

    def test_ignored_host_never_enforces_even_when_opped_and_kill_switch_off(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.ignoreList.setValue(["203.0.113.71"])
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(False)
        self._grant_op(self.channel)

        self.irc.feedMsg(self._make_join("myotherbot2", "~bot", "203.0.113.71", self.channel))

        kicks = [m for m in self._queued() if m.command == "KICK"]
        self.assertEqual(kicks, [])

    def test_shildcheck_on_ignored_host_shows_ignore_not_the_full_pipeline(self):
        conf.supybot.plugins.Shild.ignoreList.setValue(["203.0.113.72"])
        m = self.getMsg("shildcheck 203.0.113.72")
        self.assertIn("[shadow-manual] checking 203.0.113.72", m.args[1])
        m2 = self.irc.takeMsg()
        self.assertIn("ALLOW", m2.args[1])
        self.assertIn("via ignore", m2.args[1])
        # Read-only invariant still holds -- this never writes a real record.
        self.assertFalse(Path(self._data_path).exists())

    def test_shildignore_resolves_nick_to_current_host(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        self.irc.feedMsg(self._make_join("knownfriend", "~kid", "203.0.113.73", self.channel))
        while self.irc.takeMsg() is not None:
            pass

        self.getMsg("shildignore knownfriend")
        self.assertIn("203.0.113.73", conf.supybot.plugins.Shild.ignoreList())

    def test_shildignore_bare_host_stored_directly(self):
        self.getMsg("shildignore 203.0.113.74")
        self.assertIn("203.0.113.74", conf.supybot.plugins.Shild.ignoreList())

    def test_shildignore_unknown_nick_not_host_shaped_errors(self):
        m = self.getMsg("shildignore totallyUnknownNick")
        self.assertIn("Error", m.args[1])
        self.assertEqual(list(conf.supybot.plugins.Shild.ignoreList()), [])

    def test_shildignore_twice_does_not_duplicate(self):
        self.getMsg("shildignore 203.0.113.75")
        self.getMsg("shildignore 203.0.113.75")
        self.assertEqual(list(conf.supybot.plugins.Shild.ignoreList()).count("203.0.113.75"), 1)

    def test_shildunignore_exact_match(self):
        conf.supybot.plugins.Shild.ignoreList.setValue(["203.0.113.76"])
        self.getMsg("shildunignore 203.0.113.76")
        self.assertNotIn("203.0.113.76", conf.supybot.plugins.Shild.ignoreList())

    def test_shildunignore_via_nick_resolution(self):
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        self.irc.feedMsg(self._make_join("friend2", "~f2", "203.0.113.77", self.channel))
        while self.irc.takeMsg() is not None:
            pass
        conf.supybot.plugins.Shild.ignoreList.setValue(["203.0.113.77"])

        self.getMsg("shildunignore friend2")
        self.assertNotIn("203.0.113.77", conf.supybot.plugins.Shild.ignoreList())

    def test_shildunignore_not_on_list_errors(self):
        m = self.getMsg("shildunignore 203.0.113.78")
        self.assertIn("Error", m.args[1])

    def test_shildlistignore_shows_configured_hosts(self):
        conf.supybot.plugins.Shild.ignoreList.setValue(["203.0.113.79", "203.0.113.80"])
        m = self.getMsg("shildlistignore")
        self.assertIn("203.0.113.79", m.args[1])
        self.assertIn("203.0.113.80", m.args[1])

    def test_shildlistignore_empty_shows_none(self):
        m = self.getMsg("shildlistignore")
        self.assertIn("(none)", m.args[1])

    # ---- web_add_ignore / web_remove_ignore (WebPanel write-route entry points) ----

    def test_web_add_ignore_stores_host(self):
        cb = self.irc.getCallback("Shild")
        ok, code = cb.web_add_ignore("203.0.113.90")
        self.assertTrue(ok)
        self.assertEqual(code, "ignore_added")
        self.assertIn("203.0.113.90", conf.supybot.plugins.Shild.ignoreList())

    def test_web_add_ignore_accepts_cloak(self):
        cb = self.irc.getCallback("Shild")
        try:
            self.assertEqual(cb.web_add_ignore("user/aop"), (True, "ignore_added"))
            self.assertIn("user/aop", conf.supybot.plugins.Shild.ignoreList())
        finally:
            conf.supybot.plugins.Shild.ignoreList.setValue([])

    def test_web_add_ignore_rejects_nick_shaped_input(self):
        cb = self.irc.getCallback("Shild")
        ok, code = cb.web_add_ignore("someNick")
        self.assertFalse(ok)
        self.assertEqual(code, "ignore_needs_host")
        self.assertNotIn("someNick", conf.supybot.plugins.Shild.ignoreList())

    def test_web_add_ignore_twice_does_not_duplicate(self):
        cb = self.irc.getCallback("Shild")
        cb.web_add_ignore("203.0.113.91")
        ok, code = cb.web_add_ignore("203.0.113.91")
        self.assertTrue(ok)  # already-present is still success
        self.assertEqual(list(conf.supybot.plugins.Shild.ignoreList()).count("203.0.113.91"), 1)

    def test_web_remove_ignore_removes_host(self):
        conf.supybot.plugins.Shild.ignoreList.setValue(["203.0.113.92"])
        cb = self.irc.getCallback("Shild")
        ok, code = cb.web_remove_ignore("203.0.113.92")
        self.assertTrue(ok)
        self.assertEqual(code, "ignore_removed")
        self.assertNotIn("203.0.113.92", conf.supybot.plugins.Shild.ignoreList())

    def test_web_remove_ignore_not_present_fails_cleanly(self):
        cb = self.irc.getCallback("Shild")
        ok, code = cb.web_remove_ignore("203.0.113.93")
        self.assertFalse(ok)
        self.assertEqual(code, "ignore_not_found")

    def test_concurrent_web_add_ignore_never_loses_a_host(self):
        """Regression, 2026-08-24 (found via a post-ship code review):
        ignoreList is a plain registry value with no locking of its own
        -- before this session's WebPanel write-support feature, it was
        only ever touched from the main IRC thread, so a read-modify-
        write race was impossible. web_add_ignore/web_remove_ignore made
        it reachable from a second thread (the HTTP server thread) for
        the first time, creating a genuine lost-update race: two
        concurrent adds could both read the same starting list and each
        write back a version missing the other's host. Fixed with
        self._ignore_list_lock (see __init__). Many threads adding
        DISTINCT hosts concurrently -- every single one must survive."""
        cb = self.irc.getCallback("Shild")
        hosts = [f"203.0.114.{i}" for i in range(40)]
        threads = [
            threading.Thread(target=cb.web_add_ignore, args=(h,)) for h in hosts
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        stored = set(conf.supybot.plugins.Shild.ignoreList())
        missing = set(hosts) - stored
        self.assertEqual(missing, set(), f"lost {len(missing)} host(s) to a concurrent-write race")

    # ---- owner-only gate (2026-08-09) ----

    def _unprivileged_prefix(self):
        """A hostmask with no ircdb user behind it -- distinct from
        self.prefix, which setUp() grants 'owner' to. The literal
        '__no_testcap__' suffix is required: supybot's own checkCapability
        (ircdb.py) short-circuits to True for EVERY capability during
        `supybot-test` runs (world.testing) unless the hostmask's host part
        contains this exact marker -- confirmed against ircdb.py and the
        same convention used by supybot's own bundled Config/Misc/User
        plugin tests. Without it, this test would pass even with no
        capability gate at all.
        """
        return ircutils.joinHostmask("rando", "user", "unregistered.example__no_testcap__")

    def _assert_denied_owner_capability(self, command):
        # Not assertError(): a capability denial raised from the channel
        # context gets a "nick: " prefix ahead of "Error:" (standard
        # Limnoria channel-reply convention), which fails assertError's
        # hardcoded m.args[1].startswith('Error:') check even though the
        # denial itself is correct. Check the content instead of the exact
        # prefix.
        m = self.getMsg(command, frm=self._unprivileged_prefix())
        self.assertIn("Error:", m.args[1])
        self.assertIn("owner capability", m.args[1])

    def test_shildstatus_requires_owner_capability(self):
        self._assert_denied_owner_capability("shildstatus")

    def test_shildreport_requires_owner_capability(self):
        self._assert_denied_owner_capability("shildreport")

    def test_shildcheck_requires_owner_capability(self):
        self._assert_denied_owner_capability("shildcheck 203.0.113.54")
        # And confirms it's really the capability check, not resolution
        # failing first: no decision line, no shadow record either.
        self.assertIsNone(self.irc.takeMsg())
        self.assertFalse(Path(self._data_path).exists())

    # ---- shildaudit (2026-08-22, idea from Armour's chanscan) --
    # channel-wide sweep of !shildcheck's own per-target pipeline ----

    def _drain(self):
        """Drains and returns every remaining queued message, in order.
        getMsg() already consumes the FIRST one (its own return value)
        -- callers that need everything queued by a command should
        capture getMsg()'s return separately and pass it as `first` to
        prepend it, since a naive takeMsg()-after-getMsg() loop would
        otherwise silently skip it (the exact gotcha that broke this
        test file's first draft of these shildaudit tests)."""
        rest = []
        while True:
            m = self.irc.takeMsg()
            if m is None:
                break
            rest.append(m)
        return rest

    def test_shildaudit_unknown_channel_errors(self):
        m = self.getMsg("shildaudit #not-a-channel-the-bot-is-in")
        self.assertIsNotNone(m)
        self.assertIn("Error", m.args[1])

    def test_shildaudit_requires_owner_capability(self):
        self._assert_denied_owner_capability(f"shildaudit {self.channel}")
        self.assertFalse(Path(self._data_path).exists())

    def test_shildaudit_all_trusted_cloaks_present_spends_no_lookups(self):
        """Tier 0 cloak trust resolves synchronously with zero network
        access -- a channel full of trusted cloaks costs nothing
        regardless of headcount. Uses evidence.enabled=True + a
        confident classifier explicitly, so this genuinely exercises the
        Tier0 free path, not just "evidence disabled" (a different,
        less interesting reason to be free)."""
        conf.supybot.plugins.Shild.evidence.enabled.setValue(True)
        self.irc.feedMsg(self._make_join("alice", "~a", "user/alice", self.channel))
        self.irc.feedMsg(self._make_join("bob", "~b", "user/bob", self.channel))
        self.irc.feedMsg(self._make_join("carol", "~c", "user/carol", self.channel))

        first = self.getMsg(f"shildaudit {self.channel}")

        self.assertIn("3 present (3 distinct hosts)", first.args[1])
        self.assertIn("0 need network lookups", first.args[1])
        self.assertIn("proceeding", first.args[1])

    def test_shildaudit_refuses_above_max_users(self):
        """Three genuinely unresolved bare-IP hosts (evidence enabled,
        a deliberately non-confident classifier via margin=0.0, no
        cloak) with auditMaxUsers lowered to 2 -- must refuse outright,
        never dispatching to the worker (refusal happens strictly before
        any dispatch, so this stays fully offline/hermetic)."""
        conf.supybot.plugins.Shild.evidence.enabled.setValue(True)
        conf.supybot.plugins.Shild.auditMaxUsers.setValue(2)
        _write_dummy_model(self._model_path, bias_toward="ban", margin=0.0)
        self.irc.getCallback("Shild")._classifier.reload_if_needed()
        self.irc.feedMsg(self._make_join("u1", "~u", "203.0.113.61", self.channel))
        self.irc.feedMsg(self._make_join("u2", "~u", "203.0.113.62", self.channel))
        self.irc.feedMsg(self._make_join("u3", "~u", "203.0.113.63", self.channel))

        first = self.getMsg(f"shildaudit {self.channel}")

        self.assertIn("3 need network lookups", first.args[1])
        self.assertIn("refusing", first.args[1])
        self.assertIn("auditMaxUsers", first.args[1])
        # Nothing further queued -- the preview line is the only reply.
        self.assertEqual(self._drain(), [])

    def test_shildaudit_never_writes_to_shadow_data(self):
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(False)
        self._grant_op(self.channel)
        self.irc.feedMsg(self._make_join("alice", "~a", "user/alice", self.channel))

        self.getMsg(f"shildaudit {self.channel}")
        self._drain()

        self.assertFalse(Path(self._data_path).exists(),
                          "shildaudit must never write a shadow decision record")

    def test_shildaudit_never_enforces_even_with_op_and_kill_switch_off(self):
        # bias_toward="ban" from setUp's dummy model, evidence disabled
        # by default here -> classifier-confident BAN, resolved free.
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(False)
        self._grant_op(self.channel)
        self.irc.feedMsg(self._make_join("baduser", "~b", "203.0.113.64", self.channel))

        self.getMsg(f"shildaudit {self.channel}")
        queued = self._drain()

        self.assertEqual([m for m in queued if m.command in ("KICK", "MODE")], [])

    def test_shildaudit_skips_the_bots_own_nick(self):
        # Only the bot itself is in the channel -- nothing to report.
        first = self.getMsg(f"shildaudit {self.channel}")
        self.assertIn("0 present (0 distinct hosts)", first.args[1])

    def test_shildaudit_dedupes_two_nicks_behind_one_host(self):
        self.irc.feedMsg(self._make_join("alice1", "~a", "user/alice", self.channel))
        self.irc.feedMsg(self._make_join("alice2", "~a", "user/alice", self.channel))

        first = self.getMsg(f"shildaudit {self.channel}")

        self.assertIn("2 present (1 distinct hosts)", first.args[1])

    def test_shildaudit_ignored_host_costs_no_lookup(self):
        conf.supybot.plugins.Shild.evidence.enabled.setValue(True)
        _write_dummy_model(self._model_path, bias_toward="ban", margin=0.0)
        self.irc.getCallback("Shild")._classifier.reload_if_needed()
        conf.supybot.plugins.Shild.ignoreList.setValue(["203.0.113.65"])
        self.irc.feedMsg(self._make_join("ignoredhost", "~i", "203.0.113.65", self.channel))

        first = self.getMsg(f"shildaudit {self.channel}")

        self.assertIn("0 need network lookups", first.args[1])

    def test_shildaudit_tag_is_shadow_audit_not_shadow_manual(self):
        self.irc.feedMsg(self._make_join("alice", "~a", "user/alice", self.channel))

        first = self.getMsg(f"shildaudit {self.channel}")
        queued = [first] + self._drain()

        found = False
        for m in queued:
            if m.command != "PRIVMSG":
                continue
            self.assertNotIn("[shadow-manual]", m.args[1])
            if "[shadow-audit]" in m.args[1]:
                found = True
        self.assertTrue(found, "expected at least one [shadow-audit]-tagged line")

    def test_shildignore_requires_owner_capability(self):
        self._assert_denied_owner_capability("shildignore 203.0.113.90")
        self.assertEqual(list(conf.supybot.plugins.Shild.ignoreList()), [])

    def test_shildunignore_requires_owner_capability(self):
        conf.supybot.plugins.Shild.ignoreList.setValue(["203.0.113.91"])
        self._assert_denied_owner_capability("shildunignore 203.0.113.91")
        self.assertIn("203.0.113.91", conf.supybot.plugins.Shild.ignoreList())

    def test_shildlistignore_requires_owner_capability(self):
        self._assert_denied_owner_capability("shildlistignore")

    # ---- shildconfig (2026-08-22) ----

    def test_shildconfig_requires_owner_capability(self):
        self._assert_denied_owner_capability(f"shildconfig {self.channel}")

    def test_shildconfig_must_be_sent_privately(self):
        # Sent to the channel, not a query -- the 'private' wrap
        # converter should reject this before ever reading the registry.
        m = self.getMsg(f"shildconfig {self.channel}")
        self.assertIn("Error", m.args[1])

    def test_shildconfig_shows_shild_values_and_others_not_loaded(self):
        # This class (ShildTestCase, plugins=("Shild",)) doubles as the
        # "SpamGuard/UndernetX not loaded" proof, same convention as
        # ShildXFallbackTestCase's own docstring for UndernetX.
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.messageAnalysis.get(self.channel).setValue(False)
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(True)
        conf.supybot.plugins.Shild.ollama.enabled.setValue(False)

        # getMsg() itself consumes the FIRST queued reply internally
        # (returns it) -- must be captured, or every later line in the
        # manual drain loop shifts up by one and the first is lost.
        first = self.getMsg(f"shildconfig {self.channel}", private=True)
        lines = [first.args[1]]
        while True:
            m = self.irc.takeMsg()
            if m is None:
                break
            lines.append(m.args[1])

        self.assertIn("Shild.enabled: enabled", lines)
        self.assertIn("Shild.messageAnalysis: disabled", lines)
        self.assertIn("Shild.protection.killSwitch: enabled", lines)
        self.assertIn("Shild.ollama.enabled: disabled", lines)
        self.assertIn("SpamGuard: not loaded", lines)
        self.assertIn("UndernetX: not loaded", lines)

    # ---- _pin_network_values (2026-08-22) ----

    def test_pin_network_values_reactivates_a_configured_relay_channel(self):
        """The actual bug this fixes: a network-scoped registry override
        (relayChannel) that's present in the conf file but never
        explicitly .setValue()'d during THIS process's run gets silently
        dropped from the next clean-shutdown write-back -- confirmed live,
        with zero error trace either way (_relay() just no-ops on an empty
        channel). _wasSet=False directly simulates "loaded from the conf
        file's cache but never re-activated" -- exactly the state that was
        found live and caused real ban/warn decisions to go unannounced
        with no visible sign anything was wrong.
        """
        conf.supybot.networks.setValue([self.irc.network])
        val = conf.supybot.plugins.Shild.relayChannel.get(":" + self.irc.network)
        val.setValue("#relay")
        val._wasSet = False

        self.irc.getCallback("Shild")._pin_network_values()

        self.assertTrue(val._wasSet)
        self.assertEqual(
            conf.supybot.plugins.Shild.relayChannel.getSpecific(network=self.irc.network)(),
            "#relay",
        )

    def test_pin_network_values_does_not_create_a_spurious_override(self):
        """A network with no relayChannel configured at all must stay
        untouched -- writing back an empty string would create a real,
        persisted override where none was ever intended."""
        conf.supybot.networks.setValue([self.irc.network, "othernet"])
        # self.irc.network's relayChannel is whatever setUp left it as
        # (unset, per this class's own convention); "othernet" is
        # definitely never configured.
        self.irc.getCallback("Shild")._pin_network_values()
        val = conf.supybot.plugins.Shild.relayChannel.get(":othernet")
        self.assertFalse(val._wasSet)

    # ---- Telegram alerts (F17 / ISC-44, ISC-45) ----

    class _FakeTelegram:
        """Records alert() calls; never touches the network."""
        def __init__(self):
            self.alerts = []

        def alert(self, review, text):
            self.alerts.append((review, text))
            return True

        def stop(self, timeout=8.0):
            pass  # die() calls this; nothing was ever started

    def _fake_telegram(self, enabled=True):
        cb = self.irc.getCallback("Shild")
        fake = self._FakeTelegram()
        cb._telegram = fake
        conf.supybot.plugins.Shild.telegram.enabled.setValue(enabled)
        return cb, fake

    def _alert_join(self, cb, *, fused_action="warn", classifier_action="warn",
                    evidence=None, account=None, event_type="join",
                    host="203.0.113.50", nick="doubter"):
        fused = fusion.FusedDecision(
            action=fused_action, confidence=0.9, source="classifier",
            reason="test")
        classifier = fusion.ClassifierResult(classifier_action, 0.9,
                                             [0.05, 0.9, 0.05])
        cb._maybe_alert_telegram(
            self.irc.network, self.channel, event_type, nick, "~id", host,
            account, classifier, fused, evidence, {"ts": 123.0})

    def test_telegram_status_and_check_read_the_live_plugin(self):
        cb = self.irc.getCallback("Shild")
        cb._snapshot_joined()
        status = cb._telegram_command("/status", "")
        self.assertIn(self.channel, status)
        self.assertIn("Shild banning:", status)
        self.assertIn("No logged join", cb._telegram_command("/check", "nobody"))

    def test_telegram_disabled_by_default_sends_nothing(self):
        cb, fake = self._fake_telegram(enabled=False)
        self._alert_join(cb)
        self.assertEqual(fake.alerts, [])

    def test_telegram_doubtful_join_alerts_with_decision(self):
        cb, fake = self._fake_telegram()
        self._alert_join(cb)
        self.assertEqual(len(fake.alerts), 1)
        review, text = fake.alerts[0]
        self.assertIn("doubter", text)
        self.assertIn("203.0.113.50", text)
        self.assertIn(self.channel, text)
        self.assertIn("Decision: 🟡 WARN", text)
        self.assertIn("Classifier: 🟡 WARN", text)
        self.assertEqual(review["target_ts"], 123.0)
        self.assertEqual(review["nick"], "doubter")
        self.assertEqual(review["host"], "203.0.113.50")
        self.assertEqual(review["original_fused_action"], "warn")

    def test_telegram_clean_classifier_allow_no_alert(self):
        cb, fake = self._fake_telegram()
        self._alert_join(cb, fused_action="allow", classifier_action="allow")
        self.assertEqual(fake.alerts, [])

    def test_telegram_geo_proxy_address_alerts_despite_allow_classifier(self):
        cb, fake = self._fake_telegram()
        ev = evidence_mod.HostEvidence(geo_proxy=True)
        self._alert_join(cb, fused_action="allow", classifier_action="allow",
                         evidence=ev)
        self.assertEqual(len(fake.alerts), 1)

    def test_telegram_geo_hosting_address_alerts(self):
        cb, fake = self._fake_telegram()
        ev = evidence_mod.HostEvidence(geo_hosting=True)
        self._alert_join(cb, fused_action="allow", classifier_action="allow",
                         evidence=ev)
        self.assertEqual(len(fake.alerts), 1)

    def test_telegram_ban_decision_never_alerts(self):
        cb, fake = self._fake_telegram()
        self._alert_join(cb, fused_action="ban", classifier_action="ban")
        self.assertEqual(fake.alerts, [])

    def test_telegram_trusted_cloak_never_alerts(self):
        cb, fake = self._fake_telegram()
        ev = evidence_mod.HostEvidence(trust_tier=evidence_mod.TRUST_STRONG)
        self._alert_join(cb, evidence=ev)
        self.assertEqual(fake.alerts, [])
        # ...and the fused.source="trust" bypass shape too.
        fused = fusion.trusted_bypass(ev)
        classifier = fusion.ClassifierResult("warn", 0.9, [0.05, 0.9, 0.05])
        cb._maybe_alert_telegram(
            self.irc.network, self.channel, "join", "doubter", "~id",
            "user/cloak.host", None, classifier, fused, ev, {"ts": 1.0})
        self.assertEqual(fake.alerts, [])

    def test_telegram_services_account_never_alerts(self):
        cb, fake = self._fake_telegram()
        self._alert_join(cb, account="NickServ")
        self.assertEqual(fake.alerts, [])
        ev = evidence_mod.HostEvidence(account_present=True)
        self._alert_join(cb, evidence=ev)
        self.assertEqual(fake.alerts, [])

    def test_telegram_ignored_host_never_alerts(self):
        conf.supybot.plugins.Shild.ignoreList.setValue(["203.0.113.50"])
        cb, fake = self._fake_telegram()
        self._alert_join(cb)
        self.assertEqual(fake.alerts, [])

    def test_telegram_degraded_decision_never_alerts(self):
        cb, fake = self._fake_telegram()
        fused = fusion.FusedDecision(
            action="allow", confidence=0.0, source="degraded",
            reason="x", degraded=True, degraded_reason="no_ollama_consulted",
            label_quality="unusable")
        classifier = fusion.ClassifierResult("warn", 0.9, [0.05, 0.9, 0.05])
        cb._maybe_alert_telegram(
            self.irc.network, self.channel, "join", "doubter", "~id",
            "203.0.113.50", None, classifier, fused, None, {"ts": 1.0})
        self.assertEqual(fake.alerts, [])

    def test_telegram_messages_never_alert(self):
        cb, fake = self._fake_telegram()
        self._alert_join(cb, event_type="message")
        self.assertEqual(fake.alerts, [])

    def test_telegram_end_to_end_doubtful_join(self):
        """A real JOIN through the whole pipeline: warn-biased classifier
        -> fused warn -> exactly one alert carrying the join's details."""
        cb, fake = self._fake_telegram()
        _write_dummy_model(self._model_path, bias_toward="warn")
        cb._classifier._clf.reload()
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        self.irc.feedMsg(
            self._make_join("doubter", "~id", "203.0.113.51", self.channel))
        self.assertEqual(len(fake.alerts), 1)
        review, text = fake.alerts[0]
        self.assertIn("doubter", text)
        self.assertEqual(review["nick"], "doubter")
        self.assertEqual(review["channel"], self.channel)

    def test_telegram_review_writes_same_record_as_shildmiss(self):
        cb = self.irc.getCallback("Shild")
        cb._telegram_review({
            "target_ts": 111.0, "network": "testnet", "channel": "#c",
            "nick": "doubter", "ident": "~id", "host": "203.0.113.50",
            "original_fused_action": "warn",
        }, "ban", "telegram:9")
        lines = Path(self._reviews_path).read_text().strip().splitlines()
        self.assertEqual(len(lines), 1)
        rec = json.loads(lines[0])
        self.assertEqual(rec["kind"], "allow_review")
        self.assertEqual(rec["verdict"], "ban")
        self.assertEqual(rec["reviewer"], "telegram:9")
        self.assertEqual(rec["note"], "telegram button")
        self.assertEqual(rec["target_ts"], 111.0)
        self.assertEqual(rec["nick"], "doubter")
        self.assertEqual(rec["host"], "203.0.113.50")
        self.assertEqual(rec["original_fused_action"], "warn")
        self.assertIsNone(rec["ban_id"])
        # A press records a verdict only -- it must never produce an
        # enforcement or silence record.
        self.assertFalse(Path(self._enforcement_path).exists())
        self.assertFalse(Path(self._silence_log_path).exists())

    def _queued(self):
        """All messages currently queued to be sent, without dequeuing
        them (avoids the outgoing-queue's real-time throttling, which
        would make a plain takeMsg() loop flaky in a fast-running test).
        IrcMsgQueue's three priority buckets are plain lists (smallqueue
        subclasses list) -- safe to read directly.
        """
        q = self.irc.queue
        return list(q.highpriority) + list(q.normal) + list(q.lowpriority)

    def _grant_op(self, channel):
        """Simulates the server granting the bot real op -- e.g. via
        ChanServ/X once Phase 2's auth plugins are configured with real
        credentials. Feeding this through the normal IrcState update path
        (rather than poking irc.state directly) is what makes this test
        prove the real is_opped() check, not a mocked one.
        """
        from supybot import ircmsgs
        self.irc.feedMsg(ircmsgs.IrcMsg(
            command="MODE", args=(channel, "+o", self.irc.nick),
            prefix="ChanServ!ChanServ@services.",
        ))

    def _make_join(self, nick, ident, host, channel):
        from supybot import ircmsgs
        return ircmsgs.IrcMsg(command="JOIN", args=(channel,),
                               prefix=f"{nick}!{ident}@{host}")

    def _make_kick(self, actor, actor_ident, actor_host, channel, target_nick, reason):
        from supybot import ircmsgs
        return ircmsgs.IrcMsg(command="KICK", args=(channel, target_nick, reason),
                               prefix=f"{actor}!{actor_ident}@{actor_host}")

    def _make_ban(self, actor, actor_ident, actor_host, channel, mask):
        from supybot import ircmsgs
        return ircmsgs.IrcMsg(command="MODE", args=(channel, "+b", mask),
                               prefix=f"{actor}!{actor_ident}@{actor_host}")


class ShildXFallbackTestCase(ChannelPluginTestCase):
    """The 2026-08-16 X-routed enforcement fallback: a real UndernetX
    instance is loaded (unlike ShildTestCase above, which proves the
    "UndernetX not loaded" degradation path), and its X-capability cache
    is seeded directly -- same "seed the real object, don't mock"
    pattern SpamGuard's own tests already use for its TermStore -- so
    these tests exercise the ACTUAL x_enforcement_available()/
    enforce_ban_via_x() gate, not a stand-in for it.
    """
    plugins = ("Shild", "UndernetX")

    def setUp(self):
        self._tmpdir = tempfile.mkdtemp()
        self._model_path = str(Path(self._tmpdir) / "model.npz")
        self._data_path = str(Path(self._tmpdir) / "shadow.jsonl")
        self._enforcement_path = str(Path(self._tmpdir) / "enforcement.jsonl")
        self._ban_ids_path = str(Path(self._tmpdir) / "ban_ids.json")
        _write_dummy_model(self._model_path, bias_toward="ban")

        conf.supybot.plugins.Shild.classifier.modelPath.setValue(self._model_path)
        conf.supybot.plugins.Shild.shadowDataPath.setValue(self._data_path)
        conf.supybot.plugins.Shild.enforcementLogPath.setValue(self._enforcement_path)
        conf.supybot.plugins.Shild.silenceLogPath.setValue(
            str(Path(self._tmpdir) / "silence_actions.jsonl"))
        conf.supybot.plugins.Shild.silence.storePath.setValue(
            str(Path(self._tmpdir) / "silences.json"))
        conf.supybot.plugins.Shild.banIdsPath.setValue(self._ban_ids_path)
        conf.supybot.plugins.Shild.pendingUnbansPath.setValue(
            self._ban_ids_path + ".unbans")
        conf.supybot.plugins.Shild.thresholds.classifierAct.setValue(0.5)
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        # See ShildTestCase.setUp()'s own comment -- read by
        # _pin_network_values(), called from every plugin __init__.
        conf.supybot.networks.setValue([])
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(False)
        conf.supybot.plugins.Shild.ignoreList.setValue([])
        conf.supybot.plugins.Shild.decisionCache.enabled.setValue(True)
        conf.supybot.plugins.Shild.decisionCache.ttlSecs.setValue(1800.0)
        # Same cross-test reset as ShildTestCase.setUp: a leaked
        # telegram.enabled=True plus ShildTestCase's fake secretsPath
        # would make THIS class's plugin __init__ start a real
        # TelegramAlerter thread polling api.telegram.org.
        conf.supybot.plugins.Shild.telegram.enabled.setValue(False)
        conf.supybot.plugins.Shild.secretsPath.setValue("secrets.json")

        super().setUp()

        self.irc.state.supported["NETWORK"] = "UnderNet"
        self._x = self.irc.getCallback("UndernetX")
        self._x.identified = True
        conf.supybot.plugins.UndernetX.auth.username.setValue("shild")
        conf.supybot.plugins.UndernetX.auth.password.setValue("")
        conf.supybot.plugins.UndernetX.enforcement.preferXCommands.get(
            self.channel).setValue(True)
        # A network+channel-qualified override, once set by ANY test
        # anywhere in this process, permanently takes precedence over the
        # bare-channel value above -- see plugins/UndernetX/test.py's own
        # setUp for the canonical fix/explanation (2026-08-16). Reset
        # (not just re-assert) so this class is correct regardless of
        # what ran before it, without itself becoming a source of the
        # same leak for whatever runs after it.
        net_specific = conf.supybot.plugins.UndernetX.enforcement.preferXCommands.get(
            ":" + self.irc.network).get(self.channel)
        net_specific.setValue(False)
        net_specific._wasSet = False
        conf.supybot.plugins.UndernetX.enforcement.xFallbackEnabled.setValue(True)
        conf.supybot.plugins.UndernetX.enforcement.minAccessLevel.setValue(100)
        conf.supybot.plugins.UndernetX.enforcement.probeTtlSecs.setValue(3600)
        conf.supybot.plugins.UndernetX.enforcement.probeMinIntervalSecs.setValue(60)

    def _seed_x_usable(self):
        from plugins.UndernetX.xprobe import ProbeVerdict
        self._x._capabilities.record(
            "test", ircutils.toLower(self.channel),
            ProbeVerdict(state="usable", access_level=500), [],
        )

    def _queued(self):
        q = self.irc.queue
        return list(q.highpriority) + list(q.normal) + list(q.lowpriority)

    def _make_join(self, nick, ident, host):
        from supybot import ircmsgs
        return ircmsgs.IrcMsg(command="JOIN", args=(self.channel,),
                               prefix=f"{nick}!{ident}@{host}")

    def test_not_opped_available_fires_x_ban_and_kick_not_native(self):
        self._seed_x_usable()
        self.irc.feedMsg(self._make_join("baduser", "~bad", "203.0.113.20"))

        native = [m for m in self._queued()
                  if m.command in ("KICK", "MODE") and m.args[0] == self.channel]
        self.assertEqual(native, [], "must not use the native path when X is available")
        x_privmsgs = [m for m in self._queued()
                      if m.command == "PRIVMSG" and m.args[0] == "X@channels.undernet.org"]
        self.assertEqual(len(x_privmsgs), 2, "expected a BAN then a KICK sent to X")
        self.assertTrue(x_privmsgs[0].args[1].startswith(f"BAN {self.channel} "))
        self.assertTrue(x_privmsgs[1].args[1].startswith(f"KICK {self.channel} "))
        self.assertTrue(Path(self._enforcement_path).exists())
        record = json.loads(Path(self._enforcement_path).read_text().strip().splitlines()[-1])
        self.assertEqual(record["via"], "x")

    def test_not_opped_no_cache_entry_enforces_nothing_but_triggers_a_probe(self):
        # No _seed_x_usable() -- the cache is empty.
        self.irc.feedMsg(self._make_join("baduser2", "~bad", "203.0.113.21"))

        acted = [m for m in self._queued() if m.command in ("KICK", "MODE")]
        self.assertEqual(acted, [], "must not use the native path")
        x_privmsgs = [m for m in self._queued() if m.command == "PRIVMSG"
                      and m.args[0] == "X@channels.undernet.org"]
        self.assertEqual(len(x_privmsgs), 1, "expected exactly one lazy ACCESS probe")
        self.assertTrue(x_privmsgs[0].args[1].startswith("ACCESS "))
        self.assertFalse(Path(self._enforcement_path).exists())

    def test_not_opped_channel_not_opted_in_does_nothing_not_even_a_probe(self):
        conf.supybot.plugins.UndernetX.enforcement.preferXCommands.get(
            self.channel).setValue(False)
        self.irc.feedMsg(self._make_join("baduser3", "~bad", "203.0.113.22"))
        self.assertEqual(self._queued(), [])
        self.assertFalse(Path(self._enforcement_path).exists())

    def test_not_opped_arm_switch_off_does_nothing_even_with_usable_cache(self):
        self._seed_x_usable()
        conf.supybot.plugins.UndernetX.enforcement.xFallbackEnabled.setValue(False)
        self.irc.feedMsg(self._make_join("baduser4", "~bad", "203.0.113.23"))
        self.assertEqual(self._queued(), [])
        self.assertFalse(Path(self._enforcement_path).exists())

    def test_not_opped_not_identified_does_nothing(self):
        self._seed_x_usable()
        self._x.identified = False
        self.irc.feedMsg(self._make_join("baduser5", "~bad", "203.0.113.24"))
        self.assertEqual(self._queued(), [])

    def test_killswitch_still_gates_the_x_path(self):
        self._seed_x_usable()
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(True)
        self.irc.feedMsg(self._make_join("baduser6", "~bad", "203.0.113.25"))
        x_privmsgs = [m for m in self._queued() if m.command == "PRIVMSG"
                      and m.args[0] == "X@channels.undernet.org"]
        self.assertEqual(x_privmsgs, [], "killSwitch must block the X path too")

    def test_opped_always_uses_native_path_never_x_even_with_usable_cache(self):
        # The single most important guarantee: X is a FALLBACK, never a
        # substitute for real op.
        self._seed_x_usable()
        from supybot import ircmsgs
        self.irc.feedMsg(ircmsgs.IrcMsg(
            command="MODE", args=(self.channel, "+o", self.irc.nick),
            prefix="ChanServ!ChanServ@services.",
        ))
        self.irc.feedMsg(self._make_join("baduser7", "~bad", "203.0.113.26"))

        kicks = [m for m in self._queued() if m.command == "KICK"]
        bans = [m for m in self._queued() if m.command == "MODE" and m.args[1] == "+b"]
        self.assertEqual(len(kicks), 1)
        self.assertEqual(len(bans), 1)
        x_privmsgs = [m for m in self._queued() if m.command == "PRIVMSG"
                      and m.args[0] == "X@channels.undernet.org"]
        self.assertEqual(x_privmsgs, [], "opped enforcement must never touch X")
        record = json.loads(Path(self._enforcement_path).read_text().strip().splitlines()[-1])
        self.assertEqual(record["via"], "native")

    def test_unavailable_x_fallback_does_not_consume_a_ban_id(self):
        # No _seed_x_usable() -- unavailable, so the join resolves to
        # "not opped, no X fallback" (a probe fires, but nothing enforces).
        self.irc.feedMsg(self._make_join("baduser8", "~bad", "203.0.113.27"))
        self.assertFalse(Path(self._enforcement_path).exists())

        # A SUBSEQUENT, genuinely available enforcement must still get
        # ban id 1 -- the unavailable miss above must not have consumed one.
        self._seed_x_usable()
        self.irc.feedMsg(self._make_join("baduser9", "~bad", "203.0.113.28"))
        record = json.loads(Path(self._enforcement_path).read_text().strip().splitlines()[-1])
        self.assertIn("[ID: 1]", record["reason"])


class ShildConfigTestCase(ChannelPluginTestCase):
    """shildconfig (2026-08-22) with real SpamGuard and UndernetX
    instances loaded -- unlike ShildTestCase above (neither loaded,
    proves both "not loaded" fallback lines), these tests exercise the
    actual cross-plugin registry reads.
    """
    plugins = ("Shild", "SpamGuard", "UndernetX")

    def setUp(self):
        self._tmpdir = tempfile.mkdtemp()
        self._model_path = str(Path(self._tmpdir) / "model.npz")
        self._data_path = str(Path(self._tmpdir) / "shadow.jsonl")
        _write_dummy_model(self._model_path, bias_toward="allow")

        conf.supybot.plugins.Shild.classifier.modelPath.setValue(self._model_path)
        conf.supybot.plugins.Shild.shadowDataPath.setValue(self._data_path)
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.messageAnalysis.get(self.channel).setValue(True)
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(False)
        conf.supybot.plugins.Shild.ollama.enabled.setValue(True)
        # See ShildTestCase.setUp()'s own comment -- read by
        # _pin_network_values(), called from every plugin __init__.
        conf.supybot.networks.setValue([])

        self._sg_terms_path = str(Path(self._tmpdir) / "spamguard_terms.json")
        self._sg_host_bans_path = str(Path(self._tmpdir) / "spamguard_host_bans.json")
        conf.supybot.plugins.SpamGuard.termsPath.setValue(self._sg_terms_path)
        conf.supybot.plugins.SpamGuard.hostBansPath.setValue(self._sg_host_bans_path)
        conf.supybot.plugins.SpamGuard.pendingUnbansPath.setValue(
            self._sg_host_bans_path + ".unbans")
        conf.supybot.plugins.SpamGuard.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.SpamGuard.floodEnabled.get(self.channel).setValue(True)
        conf.supybot.plugins.SpamGuard.groupFloodEnabled.get(self.channel).setValue(False)
        conf.supybot.plugins.SpamGuard.hilightEnabled.get(self.channel).setValue(False)
        conf.supybot.plugins.SpamGuard.capsEnabled.get(self.channel).setValue(False)
        conf.supybot.plugins.SpamGuard.mojibakeEnabled.get(self.channel).setValue(False)
        conf.supybot.plugins.SpamGuard.raidEnabled.get(self.channel).setValue(False)
        conf.supybot.plugins.SpamGuard.repeatCharsEnabled.get(self.channel).setValue(False)
        conf.supybot.plugins.SpamGuard.cloneScanEnabled.get(self.channel).setValue(False)
        conf.supybot.plugins.SpamGuard.protection.killSwitch.setValue(True)
        conf.supybot.plugins.SpamGuard.hostBanAutoRebanEnabled.setValue(False)

        conf.supybot.plugins.UndernetX.enforcement.preferXCommands.get(
            self.channel).setValue(True)
        conf.supybot.plugins.UndernetX.enforcement.xFallbackEnabled.setValue(False)
        # Same cross-test reset as ShildTestCase.setUp -- see its comment.
        conf.supybot.plugins.Shild.telegram.enabled.setValue(False)
        conf.supybot.plugins.Shild.secretsPath.setValue("secrets.json")

        super().setUp()

        # preferXCommands is a real, already-documented cross-test leak
        # risk -- see plugins/UndernetX/test.py's own setUp for the
        # original, canonical fix and full explanation (2026-08-16): a
        # network+channel-qualified override, once explicitly .setValue()'d
        # by ANY test anywhere in this process, permanently takes
        # precedence over the bare-channel value from then on
        # (getSpecific()'s own resolution order), and merely setting it to
        # a "safe" value doesn't help -- .setValue() always flips _wasSet,
        # so it still wins over the bare form. Must clear ._wasSet directly
        # to genuinely restore "never touched", exactly like UndernetX's
        # own test.py already does. Confirmed live (2026-08-22): a first
        # attempt here that instead tried to defensively re-assert a value
        # in setUp (rather than truly resetting) fixed THIS class but
        # broke ShildXFallbackTestCase/SpamGuardXFallbackTestCase, which
        # only defended the bare-channel form -- this reset avoids the
        # whack-a-mole entirely by never leaving a precedence-winning node
        # behind for any other class to trip over.
        net_specific = conf.supybot.plugins.UndernetX.enforcement.preferXCommands.get(
            ":" + self.irc.network).get(self.channel)
        net_specific.setValue(False)
        net_specific._wasSet = False

    def _lines(self, command):
        # getMsg() itself calls irc.takeMsg() once internally to fetch
        # its return value -- the FIRST queued reply -- so it must be
        # captured here too, or it's silently dropped and every
        # subsequent line in the manual drain loop below shifts up by
        # one (same class of gotcha already documented repeatedly in
        # this codebase for a command issued right after real
        # enforcement queued its own messages first).
        first = self.getMsg(command, private=True)
        lines = [first.args[1]] if first is not None else []
        while True:
            m = self.irc.takeMsg()
            if m is None:
                break
            lines.append(m.args[1])
        return lines

    def test_shows_every_shild_and_spamguard_value_for_the_channel(self):
        lines = self._lines(f"shildconfig {self.channel}")

        self.assertIn("Shild.enabled: enabled", lines)
        self.assertIn("Shild.messageAnalysis: enabled", lines)
        self.assertIn("Shild.protection.killSwitch: disabled", lines)
        self.assertIn("Shild.ollama.enabled: enabled", lines)
        self.assertIn("SpamGuard.enabled: enabled", lines)
        self.assertIn("SpamGuard.floodEnabled: enabled", lines)
        self.assertIn("SpamGuard.groupFloodEnabled: disabled", lines)
        self.assertIn("SpamGuard.hilightEnabled: disabled", lines)
        self.assertIn("SpamGuard.capsEnabled: disabled", lines)
        self.assertIn("SpamGuard.mojibakeEnabled: disabled", lines)
        self.assertIn("SpamGuard.raidEnabled: disabled", lines)
        self.assertIn("SpamGuard.repeatCharsEnabled: disabled", lines)
        self.assertIn("SpamGuard.cloneScanEnabled: disabled", lines)
        self.assertIn("SpamGuard.protection.killSwitch: enabled", lines)
        self.assertIn("SpamGuard.hostBanAutoRebanEnabled: disabled", lines)
        self.assertIn("UndernetX.enforcement.preferXCommands: enabled", lines)
        self.assertIn("UndernetX.enforcement.xFallbackEnabled: disabled", lines)

    def test_reflects_a_different_channel_toggle_state_independently(self):
        # Per-channel values are genuinely per-channel -- a second
        # channel with different settings must show its OWN state, not
        # leak self.channel's.
        other = "#otherchannel"
        conf.supybot.plugins.Shild.enabled.get(other).setValue(False)
        conf.supybot.plugins.SpamGuard.floodEnabled.get(other).setValue(False)
        conf.supybot.plugins.UndernetX.enforcement.preferXCommands.get(other).setValue(False)

        lines = self._lines(f"shildconfig {other}")
        self.assertIn("Shild.enabled: disabled", lines)
        self.assertIn("SpamGuard.floodEnabled: disabled", lines)
        self.assertIn("UndernetX.enforcement.preferXCommands: disabled", lines)

    def test_channel_value_resolves_network_specific_override(self):
        # 2026-08-22 fix: a bare .get(channel)() would miss a
        # network-qualified override entirely -- must use the same
        # getSpecific(network=, channel=) resolution self.registryValue()
        # itself uses. Sets the network-specific override with the exact
        # same construction callbacks.py's own setRegistryValue() uses
        # internally (group.get(':' + network).get(channel)) -- confirmed
        # by reading that method's source, not guessed; a naive
        # .get(channel).get(':' + network) ordering does NOT work
        # (getSpecific looks for the network segment first).
        val = conf.supybot.plugins.UndernetX.enforcement.preferXCommands
        val.get(self.channel).setValue(True)
        val.get(":" + self.irc.network).get(self.channel).setValue(False)

        lines = self._lines(f"shildconfig {self.channel}")
        self.assertIn("UndernetX.enforcement.preferXCommands: disabled", lines)

    def test_global_switches_unaffected_by_which_channel_is_queried(self):
        # protection.killSwitch/hostBanAutoRebanEnabled/ollama.enabled
        # are global, not channel-scoped -- must read identically
        # regardless of which channel argument is passed.
        lines_a = self._lines(f"shildconfig {self.channel}")
        lines_b = self._lines("shildconfig #some-other-channel-entirely")
        for line in ("Shild.protection.killSwitch: disabled",
                     "SpamGuard.protection.killSwitch: enabled",
                     "SpamGuard.hostBanAutoRebanEnabled: disabled",
                     "UndernetX.enforcement.xFallbackEnabled: disabled"):
            self.assertIn(line, lines_a)
            self.assertIn(line, lines_b)


class ShildProbationTestCase(ChannelPluginTestCase):
    """ISC-42 wiring (2026-12-05): a JOIN Shild lets in but doubts is
    handed to SpamGuard.probation_add(); trusted/enforced/disabled cases
    are not. Uses the same dummy ban-biased classifier model as
    ShildTestCase -- classifier_act 0.5 makes every join a confident
    `ban` verdict, and Shild's kill switch stays ON so nothing is ever
    really enforced: exactly the "let in but doubted" shape probation
    exists for.
    """

    plugins = ("Shild", "SpamGuard")

    def setUp(self):
        self._tmpdir = tempfile.mkdtemp()
        self._model_path = str(Path(self._tmpdir) / "model.npz")
        self._data_path = str(Path(self._tmpdir) / "shadow.jsonl")
        _write_dummy_model(self._model_path, bias_toward="ban")

        conf.supybot.plugins.Shild.classifier.modelPath.setValue(self._model_path)
        conf.supybot.plugins.Shild.shadowDataPath.setValue(self._data_path)
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        # evidence off keeps every join on the synchronous
        # classifier-confident path -- no worker thread, no network.
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(True)
        conf.supybot.plugins.Shild.thresholds.classifierAct.setValue(0.5)
        conf.supybot.plugins.Shild.decisionCache.enabled.setValue(True)
        conf.supybot.plugins.Shild.decisionCache.ttlSecs.setValue(1800.0)
        conf.supybot.plugins.Shild.ignoreList.setValue([])
        conf.supybot.networks.setValue([])

        self._sg_terms_path = str(Path(self._tmpdir) / "spamguard_terms.json")
        self._sg_host_bans_path = str(Path(self._tmpdir) / "spamguard_host_bans.json")
        conf.supybot.plugins.SpamGuard.termsPath.setValue(self._sg_terms_path)
        conf.supybot.plugins.SpamGuard.hostBansPath.setValue(self._sg_host_bans_path)
        conf.supybot.plugins.SpamGuard.pendingUnbansPath.setValue(
            self._sg_host_bans_path + ".unbans")
        conf.supybot.plugins.SpamGuard.enabled.get(self.channel).setValue(True)
        conf.supybot.plugins.SpamGuard.probation.enabled.setValue(True)
        conf.supybot.plugins.SpamGuard.probation.minutes.setValue(10)
        super().setUp()

    def _queued(self):
        q = self.irc.queue
        return list(q.highpriority) + list(q.normal) + list(q.lowpriority)

    def _join(self, nick, ident="~i", host="203.0.113.70__no_testcap__"):
        self.irc.feedMsg(ircmsgs.IrcMsg(
            command="JOIN", args=(self.channel,),
            prefix=f"{nick}!{ident}@{host}"))

    def _probation_keys(self):
        cb = self.irc.getCallback("SpamGuard")
        return {(k[1], k[2]) for k in cb._probation}

    def test_doubtful_join_reaches_spamguard_probation(self):
        self._join("doubter")
        self.assertIn((self.channel, "doubter"), self._probation_keys())

    def test_probation_disabled_means_no_tracking(self):
        conf.supybot.plugins.SpamGuard.probation.enabled.setValue(False)
        self._join("doubter2")
        self.assertEqual(self._probation_keys(), set())

    def test_trusted_cloak_join_is_never_probated(self):
        # evidence on + a registered cloak: Tier 0 trust resolves the
        # join to allow before any doubt can form, even though the
        # classifier itself says ban.
        conf.supybot.plugins.Shild.evidence.enabled.setValue(True)
        self._join("cloaked", host="user/alice")
        self.assertEqual(self._probation_keys(), set())

    def test_enforced_ban_is_not_probated(self):
        # kill switch off + real op: the ban verdict becomes a REAL
        # kick+ban, so the user was not "let in" -- nothing to watch.
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(False)
        self.irc.feedMsg(ircmsgs.IrcMsg(
            command="MODE", args=(self.channel, "+o", self.irc.nick),
            prefix="ChanServ!ChanServ@services.",
        ))
        try:
            self._join("banneduser")
            self.assertEqual(self._probation_keys(), set())
            self.assertTrue(
                any(m.command == "KICK" for m in self._queued()),
                "expected the ban verdict to actually enforce")
        finally:
            conf.supybot.plugins.Shild.protection.killSwitch.setValue(True)
