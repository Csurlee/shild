"""Pure unit tests for plugins/WebPanel/announce.py -- no supybot import,
no IRC harness (unittest.TestCase so it runs under plain unittest as well
as pytest; same convention as tests/test_webpanel_settings.py).

The load-bearing assertions: every audit action type produces a sane
"[panel] ..." line, network routing matches the spec (per-channel -> that
network, channel-list/target settings -> networks of added/removed
entries, everything else -> global/None), a SpamGuard term's TEXT can
never appear in a message (category+id only), control characters are
stripped, the line is capped at 350 chars, and the rate limiter admits
10/minute then collapses the tail into one summary count.
"""
import unittest

from plugins.WebPanel import announce
from plugins.WebPanel.announce import (
    MAX_LINE,
    RateLimiter,
    message_for,
    networks_for,
    summary_message,
)


class MessageForTest(unittest.TestCase):
    def test_killswitch_set(self):
        msg = message_for("killswitch_set", "alice",
                          {"key": "spamguard_kill_switch", "value": False})
        self.assertEqual(
            msg,
            "[panel] alice turned SpamGuard enforcement kill switch OFF")
        msg = message_for("killswitch_set", "alice",
                          {"key": "shild_kill_switch", "value": True})
        self.assertIn("ON", msg)

    def test_channel_toggle_set(self):
        msg = message_for(
            "channel_toggle_set", "alice",
            {"network": "libera", "channel": "#windrop",
             "key": "spamguard_raid", "value": True})
        self.assertTrue(msg.startswith("[panel] alice "))
        self.assertIn("SpamGuard: raid heuristic", msg)
        self.assertIn("libera/#windrop", msg)
        self.assertIn("on", msg)

    def test_ignore_add_both_targets(self):
        msg = message_for(
            "ignore_add", "alice",
            {"host": "203.0.113.5", "target": "both",
             "changed": ["shild", "spamguard"]})
        self.assertEqual(
            msg,
            "[panel] alice added ignore host 203.0.113.5 (Shild and SpamGuard)")

    def test_ignore_remove_single_target(self):
        msg = message_for(
            "ignore_remove", "alice",
            {"host": "198.51.100.9", "target": "spamguard",
             "changed": ["spamguard"]})
        self.assertIn("removed ignore host 198.51.100.9", msg)
        self.assertIn("(SpamGuard)", msg)
        self.assertNotIn("Shild and", msg)

    def test_term_added_never_repeats_text(self):
        msg = message_for(
            "term_added", "alice",
            {"category": "word", "text": "buyscheapstuff.example",
             "term_id": 42, "duplicate": False})
        self.assertIn("[panel] alice", msg)
        self.assertIn("word", msg)
        self.assertIn("42", msg)
        # The whole point: the spam term's text must NOT be in the line.
        self.assertNotIn("buyscheapstuff", msg)

    def test_term_added_duplicate_flagged(self):
        msg = message_for(
            "term_added", "alice",
            {"category": "word", "text": "x", "term_id": 7,
             "duplicate": True})
        self.assertIn("already present", msg)

    def test_term_removed_uses_category_and_id(self):
        msg = message_for(
            "term_removed", "alice",
            {"term_id": 9, "category": "phrase"})
        self.assertIn("removed SpamGuard phrase term", msg)
        self.assertIn("9", msg)

    def test_history_undo(self):
        msg = message_for(
            "history_undo", "alice",
            {"network": "undernet", "channel": "#windrop",
             "host": "203.0.113.5"})
        self.assertIn("203.0.113.5", msg)
        self.assertIn("undernet/#windrop", msg)

    def test_hostban_removed(self):
        msg = message_for("hostban_removed", "alice",
                          {"host": "192.0.2.1"})
        self.assertIn("host-ban", msg)
        self.assertIn("192.0.2.1", msg)

    def test_settings_set_unchanged_says_nothing(self):
        for key, value in (("spamguard_exempt_registered", True),
                           ("raidmode_threshold", 8),
                           ("shild_observe_only_channels", ["test/#only"])):
            self.assertIsNone(announce.message_for(
                "settings_set", "alice", {"key": key, "old": value, "new": value}))

    def test_settings_set_int(self):
        msg = message_for(
            "settings_set", "alice",
            {"key": "raidmode_threshold", "plugin": "RaidMode",
             "old": 8, "new": 12})
        self.assertEqual(
            msg, "[panel] alice set RaidMode join threshold: 8 -> 12")

    def test_settings_set_bool(self):
        msg = message_for(
            "settings_set", "alice",
            {"key": "spamguard_host_ban_watch", "plugin": "SpamGuard",
             "old": False, "new": True})
        self.assertIn("SpamGuard host-ban watch", msg)
        self.assertIn("off -> on", msg)

    def test_settings_set_channels_list(self):
        msg = message_for(
            "settings_set", "alice",
            {"key": "shild_observe_only_channels", "plugin": "Shild",
             "old": ["libera/#a"], "new": ["libera/#a", "undernet/#b"]})
        self.assertIn("observe-only", msg)
        self.assertIn("libera/#a undernet/#b", msg)

    def test_settings_set_unknown_key_still_names_key(self):
        msg = message_for(
            "settings_set", "alice",
            {"key": "not_a_real_key", "plugin": "X", "old": 1, "new": 2})
        self.assertIn("[panel] alice", msg)
        self.assertIn("not_a_real_key", msg)

    def test_unknown_action_gets_generic_line(self):
        msg = message_for("some_future_write", "alice",
                          {"secret_detail": "should-not-appear"})
        self.assertTrue(msg.startswith("[panel] alice "))
        self.assertIn("some_future_write", msg)
        self.assertNotIn("should-not-appear", msg)

    def test_client_ip_can_never_appear(self):
        # client_ip is an audit.record() argument, never a detail key --
        # but even if a future caller stuck it in detail, the message
        # builders only read named keys, so it can't leak.
        msg = message_for(
            "killswitch_set", "alice",
            {"key": "shild_kill_switch", "value": True,
             "client_ip": "203.0.113.99"})
        self.assertNotIn("203.0.113.99", msg)


class SanitisingTest(unittest.TestCase):
    def test_control_characters_and_newlines_stripped(self):
        msg = message_for(
            "ignore_add", "al\nice\x01",
            {"host": "203.0.113.5\r\nJOIN #x", "target": "shild",
             "changed": ["shild"]})
        self.assertNotIn("\n", msg)
        self.assertNotIn("\r", msg)
        self.assertNotIn("\x01", msg)
        self.assertIn("alice", msg)
        # The injected newline must not have created a second line.
        self.assertEqual(len(msg.splitlines()), 1)

    def test_line_capped_at_max(self):
        msg = message_for(
            "settings_set", "alice",
            {"key": "shild_observe_only_channels", "plugin": "Shild",
             "old": [], "new": ["n/" + "#" + "x" * 5000]})
        self.assertLessEqual(len(msg), MAX_LINE)
        self.assertTrue(msg.startswith("[panel]"))

    def test_actor_and_values_cleaned(self):
        msg = message_for(
            "hostban_removed", "bo\tb",
            {"host": "1.2.3.4\x7f\x9f"})
        self.assertTrue(msg.startswith("[panel] bo"))
        self.assertNotIn("\t", msg)
        self.assertIn("1.2.3.4", msg)


class NetworksForTest(unittest.TestCase):
    def test_channel_toggle_is_that_network(self):
        self.assertEqual(
            networks_for("channel_toggle_set",
                         {"network": "libera", "channel": "#windrop"}),
            ("libera",))

    def test_history_undo_is_that_network(self):
        self.assertEqual(
            networks_for("history_undo",
                         {"network": "undernet", "channel": "#x",
                          "host": "h"}),
            ("undernet",))

    def test_global_actions_are_global(self):
        for action, detail in (
            ("killswitch_set", {"key": "shild_kill_switch", "value": True}),
            ("ignore_add", {"host": "h", "changed": ["shild"]}),
            ("term_added", {"category": "word", "term_id": 1}),
            ("term_removed", {"term_id": 1}),
            ("hostban_removed", {"host": "h"}),
            ("settings_set", {"key": "raidmode_threshold",
                              "old": 8, "new": 12}),
            ("settings_set", {"key": "spamguard_host_ban_watch",
                              "old": False, "new": True}),
            ("settings_set", {"key": "raidmode_mode_on",
                              "old": "+m", "new": "+i"}),
        ):
            self.assertIsNone(networks_for(action, detail), action)

    def test_channels_setting_single_network_diff(self):
        # Only undernet entries were added -> only undernet.
        self.assertEqual(
            networks_for("settings_set",
                         {"key": "shild_observe_only_channels",
                          "old": ["libera/#a"],
                          "new": ["libera/#a", "undernet/#b"]}),
            ("undernet",))
        # Same, removal direction.
        self.assertEqual(
            networks_for("settings_set",
                         {"key": "spamguard_observe_only_channels",
                          "old": ["libera/#a", "undernet/#b"],
                          "new": ["libera/#a"]}),
            ("undernet",))

    def test_channels_setting_multiple_networks(self):
        self.assertEqual(
            networks_for("settings_set",
                         {"key": "watchdog_expected_channels",
                          "old": [],
                          "new": ["undernet/#b", "libera/#a"]}),
            ("libera", "undernet"))

    def test_channels_setting_no_diff_is_global(self):
        self.assertIsNone(
            networks_for("settings_set",
                         {"key": "raidmode_channels",
                          "old": ["libera/#a"], "new": ["libera/#a"]}))

    def test_channels_setting_unparseable_is_global(self):
        self.assertIsNone(
            networks_for("settings_set",
                         {"key": "raidmode_channels",
                          "old": [], "new": ["not-a-netchan"]}))

    def test_target_setting_networks(self):
        self.assertEqual(
            networks_for("settings_set",
                         {"key": "raidmode_report_target",
                          "old": "", "new": "libera/#alerts"}),
            ("libera",))
        self.assertEqual(
            networks_for("settings_set",
                         {"key": "watchdog_report_target",
                          "old": "libera/#a", "new": "undernet/#b"}),
            ("libera", "undernet"))
        # Clearing the target still concerns the network it left.
        self.assertEqual(
            networks_for("settings_set",
                         {"key": "raidmode_report_target",
                          "old": "libera/#a", "new": ""}),
            ("libera",))
        # Re-writing the same target identifies no network -> global.
        self.assertIsNone(
            networks_for("settings_set",
                         {"key": "raidmode_report_target",
                          "old": "libera/#a", "new": "libera/#a"}))

    def test_missing_or_unknown_key_is_global(self):
        self.assertIsNone(networks_for("settings_set", {}))
        self.assertIsNone(networks_for("settings_set",
                                       {"key": "bogus", "old": [], "new": []}))
        self.assertIsNone(networks_for("nonsense_action", {}))


class HistoryReviewAnnounceTest(unittest.TestCase):
    def test_networks_for_routes_to_the_ban_network(self):
        self.assertEqual(
            networks_for("history_review",
                         {"network": "libera", "ban_id": 5}),
            ("libera",))
        self.assertIsNone(networks_for("history_review", {}))

    def test_message_for_right_and_wrong(self):
        msg = message_for("history_review", "alice",
                          {"ban_id": 5, "verdict": "right",
                           "network": "libera", "channel": "#c",
                           "host": "203.0.113.9"})
        self.assertEqual(msg, "[panel] alice marked Shild ban 5 right")
        msg = message_for("history_review", "alice",
                          {"ban_id": 5, "verdict": "wrong", "unban": True,
                           "network": "libera", "channel": "#c",
                           "host": "203.0.113.9"})
        self.assertIn("wrong, unban sent", msg)
        msg = message_for("history_review", "alice",
                          {"ban_id": 5, "verdict": "wrong", "unban": False})
        self.assertIn("unban queued for retry", msg)
        msg = message_for("history_review", "alice",
                          {"ban_id": 5, "verdict": "wrong", "unban": None})
        self.assertIn("no unban pending", msg)


class RateLimiterTest(unittest.TestCase):
    def test_first_ten_admitted_then_suppressed(self):
        rl = RateLimiter(limit=10, window_secs=60.0)
        verdicts = [rl.admit(1000.0 + i)[0] for i in range(15)]
        self.assertEqual(verdicts[:10], ["send"] * 10)
        self.assertEqual(verdicts[10:], ["suppress"] * 5)

    def test_window_rolls_and_flushes_backlog(self):
        rl = RateLimiter(limit=2, window_secs=60.0)
        self.assertEqual(rl.admit(0.0), ("send", 0))
        self.assertEqual(rl.admit(1.0), ("send", 0))
        self.assertEqual(rl.admit(2.0), ("suppress", 0))
        self.assertEqual(rl.admit(3.0), ("suppress", 0))
        # Past the window: room again, and the suppressed backlog is
        # reported as a flush alongside the new send.
        self.assertEqual(rl.admit(61.0), ("send", 2))
        # Backlog was consumed -- the next admit is a plain send.
        self.assertEqual(rl.admit(62.0), ("send", 0))

    def test_take_suppressed_reports_and_clears(self):
        rl = RateLimiter(limit=1, window_secs=60.0)
        rl.admit(0.0)
        rl.admit(1.0)
        rl.admit(2.0)
        self.assertEqual(rl.take_suppressed(), 2)
        self.assertEqual(rl.take_suppressed(), 0)

    def test_summary_message(self):
        self.assertEqual(summary_message(3), "[panel] 3 more panel changes")
        self.assertEqual(summary_message(1), "[panel] 1 more panel change")


if __name__ == "__main__":
    unittest.main()
