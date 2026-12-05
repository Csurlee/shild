"""Limnoria tests for Watchdog: watchdogstatus, one real timer tick with
a faked snapshot (checks.Snapshot substituted for _snapshot), report
delivery rules, and timer registration/cancellation. The pure rules
themselves (grace, once-only, cap, per-network isolation) are covered
in tests/test_watchdog_checks.py."""
import time

import supybot.conf as conf
from supybot.test import ChannelPluginTestCase

from . import checks

CFG = conf.supybot.plugins.Watchdog


class WatchdogTestCase(ChannelPluginTestCase):
    plugins = ("Watchdog",)

    def setUp(self):
        super().setUp()
        self._plugin = self.irc.getCallback("Watchdog")
        conf.supybot.networks.setValue([self.irc.network])
        # This harness's Irc has driver=None and afterConnect=False; a
        # real connected bot has both effectively true, so fake the one
        # flag _connected() reads.
        self.irc.afterConnect = True
        CFG.graceSecs.setValue(1)
        CFG.maxReportsPerHour.setValue(20)
        CFG.expectedChannels.setValue([])
        CFG.opChannels.setValue([])
        CFG.reportTarget.setValue("")
        self._plugin._tracker = checks.Tracker()
        self._snap = self._healthy_snapshot()
        self._plugin._snapshot = lambda network: self._snap
        self._drain()

    def tearDown(self):
        CFG.expectedChannels.setValue([])
        CFG.opChannels.setValue([])
        CFG.reportTarget.setValue("")
        conf.supybot.networks.setValue([])
        super().tearDown()

    def _healthy_snapshot(self, **kw):
        base = dict(
            network=self.irc.network, connected=True, nick=self.irc.nick,
            wanted_nick=self.irc.nick,
            joined=frozenset({self.channel}), opped=frozenset({self.channel}),
            expected=frozenset(), op_channels=frozenset(),
            undernet=False, x_identified=None)
        base.update(kw)
        return checks.Snapshot(**base)

    def _drain(self):
        out = []
        while (m := self.irc.takeMsg()) is not None:
            out.append(m)
        return out

    # ---- watchdogstatus / status() ----

    def test_watchdogstatus_all_healthy(self):
        self._plugin._tick(time.time())
        self.assertResponse("watchdogstatus", "all healthy")

    def test_watchdogstatus_lists_open_problem_with_age(self):
        self._snap = self._healthy_snapshot(expected=frozenset({"#nowhere"}))
        self._plugin._tick(1000.0)
        self._plugin._tick(1002.0)          # past graceSecs=1 -> reported
        self.assertRegexp(
            "watchdogstatus", r"not in #nowhere \(for \d+s\)")
        # The public status() API agrees.
        self.assertEqual(
            self._plugin.status(),
            [(self.irc.network, "not in #nowhere", 1000.0)])

    # ---- one timer tick, faked snapshot ----

    def test_problem_reported_once_after_grace_to_target(self):
        CFG.reportTarget.setValue(f"{self.irc.network}/{self.channel}")
        self._snap = self._healthy_snapshot(expected=frozenset({"#nowhere"}))
        self._plugin._tick(1000.0)
        self.assertIsNone(self.irc.takeMsg())       # inside grace: silent
        self._plugin._tick(1002.0)
        m = self.irc.takeMsg()
        self.assertEqual(m.command, "PRIVMSG")
        self.assertEqual(m.args[0], self.channel)
        self.assertEqual(
            m.args[1], f"[watchdog] {self.irc.network}: not in #nowhere")
        self._plugin._tick(1010.0)                  # still broken: no repeat
        self.assertIsNone(self.irc.takeMsg())

    def test_recovery_sent_once_problem_clears(self):
        CFG.reportTarget.setValue(f"{self.irc.network}/{self.channel}")
        self._snap = self._healthy_snapshot(expected=frozenset({"#nowhere"}))
        self._plugin._tick(1000.0)
        self._plugin._tick(1002.0)
        self.irc.takeMsg()                          # the report
        self._snap = self._healthy_snapshot()
        self._plugin._tick(1010.0)
        m = self.irc.takeMsg()
        self.assertIn("recovered: not in #nowhere", m.args[1])
        self._plugin._tick(1020.0)
        self.assertIsNone(self.irc.takeMsg())

    def test_empty_target_is_log_only(self):
        self._snap = self._healthy_snapshot(expected=frozenset({"#nowhere"}))
        self._plugin._tick(1000.0)
        self._plugin._tick(1002.0)
        self.assertIsNone(self.irc.takeMsg())

    def test_target_channel_must_be_joined(self):
        CFG.reportTarget.setValue(f"{self.irc.network}/#notjoined")
        self._snap = self._healthy_snapshot(expected=frozenset({"#nowhere"}))
        self._plugin._tick(1000.0)
        self._plugin._tick(1002.0)
        self.assertIsNone(self.irc.takeMsg())

    def test_disconnected_snapshot_reports_disconnected(self):
        self._snap = self._healthy_snapshot(connected=False,
                                            joined=frozenset(), opped=frozenset())
        self._plugin._tick(1000.0)
        self._plugin._tick(1002.0)
        self.assertEqual(self._plugin.status()[0][1], "connection is down")

    # ---- timer lifecycle ----

    def test_timer_is_registered_and_cancelled(self):
        from supybot import schedule
        self.assertIn(self._plugin._tick_name, schedule.schedule.events)
        self._plugin.die()
        self.assertNotIn(self._plugin._tick_name, schedule.schedule.events)
