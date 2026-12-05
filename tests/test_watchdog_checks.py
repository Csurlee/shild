"""Pure tests for plugins/Watchdog/checks.py -- evaluate() and Tracker.

Written as unittest.TestCase (not bare pytest functions) because the
project venv has no pytest installed; unittest runs anywhere and pytest
collects unittest.TestCase too, so this file works under both.
"""
import unittest

from plugins.Watchdog import checks


def snap(**kw):
    base = dict(
        network="libera", connected=True, nick="shild", wanted_nick="shild",
        joined=frozenset({"#a", "#b"}), opped=frozenset({"#a", "#b"}),
        expected=frozenset(), op_channels=frozenset(),
        undernet=False, x_identified=None)
    base.update(kw)
    return checks.Snapshot(**base)


def prob(kind, key="k", text="t"):
    return checks.Problem(kind, key, text)


class EvaluateTest(unittest.TestCase):
    def test_healthy_snapshot_has_no_problems(self):
        self.assertEqual(checks.evaluate(snap()), [])

    def test_wrong_nick(self):
        out = checks.evaluate(snap(nick="shild`"))
        self.assertEqual([p.kind for p in out], ["wrong_nick"])
        self.assertEqual(out[0].key, "wrong_nick:libera")
        self.assertIn("shild`", out[0].text)

    def test_wrong_nick_case_insensitive(self):
        self.assertEqual(checks.evaluate(snap(nick="SHILD")), [])

    def test_disconnected_reports_only_disconnected(self):
        out = checks.evaluate(snap(connected=False, nick="other",
                                   joined=frozenset(), expected=frozenset({"#a"})))
        self.assertEqual([p.kind for p in out], ["disconnected"])
        self.assertEqual(out[0].key, "disconnected:libera")

    def test_not_in_channel(self):
        out = checks.evaluate(snap(expected=frozenset({"#a", "#missing"})))
        kinds = [p.kind for p in out]
        self.assertEqual(kinds, ["not_in_channel"])
        self.assertIn("#missing", out[0].text)
        self.assertIn("#missing", out[0].key)

    def test_not_opped_only_when_joined(self):
        out = checks.evaluate(snap(op_channels=frozenset({"#a", "#gone"}),
                                   opped=frozenset({"#b"})))
        self.assertEqual([p.kind for p in out], ["not_opped"])
        self.assertIn("#a", out[0].text)
        self.assertNotIn("#gone", out[0].text)

    def test_not_opped_quiet_when_opped(self):
        self.assertEqual(checks.evaluate(snap(op_channels=frozenset({"#a"}))), [])

    def test_x_not_logged_in_only_on_undernet_when_known_false(self):
        self.assertEqual(checks.evaluate(snap(undernet=True, x_identified=True)), [])
        self.assertEqual(checks.evaluate(snap(undernet=True, x_identified=None)), [])
        self.assertEqual(checks.evaluate(snap(undernet=False, x_identified=False)), [])
        out = checks.evaluate(snap(undernet=True, x_identified=False))
        self.assertEqual([p.kind for p in out], ["x_not_logged_in"])
        self.assertEqual(out[0].key, "x_not_logged_in:libera")


class TrackerTest(unittest.TestCase):
    def setUp(self):
        self.tr = checks.Tracker(grace_secs=120, max_reports_per_hour=20)
        self.p = prob("wrong_nick", "wrong_nick:libera", "nick is wrong")

    def test_problem_reported_only_after_grace(self):
        u = self.tr.update(0, "libera", [self.p])
        self.assertEqual(u.reports, ())
        u = self.tr.update(119, "libera", [self.p])
        self.assertEqual(u.reports, ())
        u = self.tr.update(120, "libera", [self.p])
        self.assertEqual(u.reports, (self.p,))

    def test_reported_once_however_long_it_lasts(self):
        self.tr.update(0, "libera", [self.p])
        self.tr.update(120, "libera", [self.p])
        for t in (121, 500, 5000):
            self.assertEqual(self.tr.update(t, "libera", [self.p]).reports, ())

    def test_recovery_only_if_reported(self):
        # Clears during grace: silent, no recovery.
        self.tr.update(0, "libera", [self.p])
        u = self.tr.update(60, "libera", [])
        self.assertEqual((u.reports, u.recoveries), ((), ()))
        # Clears after being reported: exactly one recovery.
        self.tr.update(0, "libera", [self.p])
        self.tr.update(120, "libera", [self.p])
        u = self.tr.update(200, "libera", [])
        self.assertEqual(u.recoveries, (self.p,))
        u = self.tr.update(300, "libera", [])
        self.assertEqual((u.reports, u.recoveries), ((), ()))

    def test_problem_can_recur_after_recovery(self):
        self.tr.update(0, "libera", [self.p])
        self.tr.update(120, "libera", [self.p])
        self.tr.update(200, "libera", [])
        u = self.tr.update(400, "libera", [self.p])
        self.assertEqual(u.reports, ())          # grace restarts
        u = self.tr.update(520, "libera", [self.p])
        self.assertEqual(u.reports, (self.p,))

    def test_hourly_cap_drops_and_summarises(self):
        tr = checks.Tracker(grace_secs=0, max_reports_per_hour=2)
        a = prob("a", "a", "A")
        b = prob("b", "b", "B")
        c = prob("c", "c", "C")
        probs = [a, b, c]
        u = tr.update(0, "libera", probs)
        self.assertEqual(set(u.reports), {a, b})   # c dropped by the cap
        self.assertEqual(u.recoveries, ())
        # An hour later the window frees (problems still present, so no
        # recoveries compete for the slot) and the drop is summarised once.
        u = tr.update(3601, "libera", probs)
        self.assertEqual(len(u.reports), 1)
        s = u.reports[0]
        self.assertEqual(s.kind, "suppressed")
        self.assertEqual(s.text, "1 more suppressed")
        # And only once.
        u = tr.update(3700, "libera", probs)
        self.assertEqual(u.reports, ())

    def test_suppressed_problem_gets_no_recovery(self):
        tr = checks.Tracker(grace_secs=0, max_reports_per_hour=1)
        a = prob("a", "a", "A")
        b = prob("b", "b", "B")
        u = tr.update(0, "libera", [a])               # report a (only slot)
        self.assertEqual(u.reports, (a,))
        u = tr.update(10, "libera", [a, b])           # b crosses grace, cap full
        self.assertEqual((u.reports, u.recoveries), ((), ()))
        u = tr.update(20, "libera", [a])              # b clears, was never reported
        self.assertEqual((u.reports, u.recoveries), ((), ()))
        # Only a remains open; b left no trace.
        self.assertEqual(tr.open_problems(), [("libera", "A", 0.0)])

    def test_recovery_lines_count_toward_the_cap(self):
        tr = checks.Tracker(grace_secs=0, max_reports_per_hour=1)
        a = prob("a", "a", "A")
        tr.update(0, "libera", [a])               # report a (slot used)
        tr.update(10, "libera", [])               # recovery can't fit -> suppressed
        self.assertEqual(tr._nets["libera"].suppressed, 1)
        u = tr.update(3601, "libera", [])
        self.assertEqual(u.reports[0].text, "1 more suppressed")

    def test_networks_are_independent(self):
        tr = checks.Tracker(grace_secs=0, max_reports_per_hour=1)
        flood = [prob(f"p{i}", f"p{i}", f"P{i}") for i in range(5)]
        other = prob("x", "x", "X")
        u1 = tr.update(0, "libera", flood)
        self.assertEqual(len(u1.reports), 1)      # libera capped
        u2 = tr.update(0, "undernet", [other])    # undernet unaffected
        self.assertEqual(u2.reports, (other,))
        # An hour later undernet has nothing suppressed; libera summarizes its own.
        u3 = tr.update(3601, "undernet", [other])
        self.assertEqual(u3.reports, ())
        u4 = tr.update(3601, "libera", flood)
        self.assertEqual(len(u4.reports), 1)
        self.assertEqual(u4.reports[0].text, "4 more suppressed")

    def test_open_problems_reports_since(self):
        self.tr.update(100, "libera", [self.p])
        self.assertEqual(self.tr.open_problems(),
                         [("libera", "nick is wrong", 100.0)])
        self.tr.update(300, "libera", [])
        self.assertEqual(self.tr.open_problems(), [])


if __name__ == "__main__":
    unittest.main()
