"""Limnoria tests for RaidMode: observe-only by default, mode set and undone
only when enabled and opped, and only in watched channels."""
import time

import supybot.conf as conf
import supybot.ircmsgs as ircmsgs
from supybot.test import ChannelPluginTestCase

CFG = conf.supybot.plugins.RaidMode


class RaidModeTestCase(ChannelPluginTestCase):
    plugins = ("RaidMode",)

    def setUp(self):
        super().setUp()
        self._plugin = self.irc.getCallback("RaidMode")
        CFG.channels.setValue([f"{self.irc.network}/{self.channel}"])
        CFG.threshold.setValue(3)
        CFG.windowSecs.setValue(20)
        CFG.calmSecs.setValue(60)
        CFG.observeOnly.setValue(True)
        CFG.modeOn.setValue("+m")
        CFG.modeOff.setValue("-m")
        CFG.reportTarget.setValue(f"{self.irc.network}/{self.channel}")
        self._plugin._detector = self._plugin._new_detector()
        self._plugin._applied.clear()
        self._drain()

    def tearDown(self):
        CFG.channels.setValue([])
        CFG.observeOnly.setValue(True)
        CFG.reportTarget.setValue("")
        super().tearDown()

    def _drain(self):
        out = []
        while (m := self.irc.takeMsg()) is not None:
            out.append(m)
        return out

    def _join(self, n, channel=None):
        for i in range(n):
            self.irc.feedMsg(ircmsgs.IrcMsg(
                command="JOIN", args=(channel or self.channel,),
                prefix=f"raider{i}!~u@host{i}.example"))

    def _op_bot(self):
        self.irc.state.channels[self.channel].ops.add(self.irc.nick)

    def _modes(self, msgs):
        return [m for m in msgs if m.command == "MODE"]

    def test_observe_only_reports_but_sets_no_mode(self):
        self._join(3)
        msgs = self._drain()
        self.assertEqual(self._modes(msgs), [])
        said = [m.args[1] for m in msgs if m.command == "PRIVMSG"]
        self.assertTrue(any("join spike" in s and "would set +m" in s for s in said), said)

    def test_enabled_and_opped_sets_mode_then_undoes_it(self):
        CFG.observeOnly.setValue(False)
        self._op_bot()
        self._join(3)
        modes = self._modes(self._drain())
        self.assertEqual([m.args for m in modes], [(self.channel, "+m")])
        self._plugin._tick(time.time() + 1000)
        modes = self._modes(self._drain())
        self.assertEqual([m.args for m in modes], [(self.channel, "-m")])

    def test_not_opped_sets_nothing(self):
        CFG.observeOnly.setValue(False)
        self._join(3)
        msgs = self._drain()
        self.assertEqual(self._modes(msgs), [])
        self.assertTrue(any("Not opped" in m.args[1] for m in msgs if m.command == "PRIVMSG"))

    def test_mode_is_not_undone_if_it_was_not_set_by_us(self):
        self._join(3)                                 # observe-only: nothing applied
        self._drain()
        self._plugin._tick(time.time() + 1000)
        self.assertEqual(self._modes(self._drain()), [])

    def test_unwatched_channel_is_ignored(self):
        CFG.channels.setValue([])
        self._join(5)
        self.assertEqual(self._drain(), [])

    def test_invalid_mode_is_refused(self):
        CFG.observeOnly.setValue(False)
        CFG.modeOn.setValue("+o nick")
        self._op_bot()
        self._join(3)
        msgs = self._drain()
        self.assertEqual(self._modes(msgs), [])
        self.assertTrue(any("not a valid mode" in m.args[1] for m in msgs if m.command == "PRIVMSG"))

    def test_status_command(self):
        self.assertResponse("raidmodestatus", "no raids in progress")
        self._join(3)
        self._drain()
        self.assertRegexp("raidmodestatus", r"for \d+s")

    def test_timer_is_registered_and_cancelled(self):
        from supybot import schedule
        self.assertIn(self._plugin._tick_name, schedule.schedule.events)
        self._plugin.die()
        self.assertNotIn(self._plugin._tick_name, schedule.schedule.events)
