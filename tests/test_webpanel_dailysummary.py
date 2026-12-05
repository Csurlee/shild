"""Pure unit tests for plugins/WebPanel/dailysummary.py -- no supybot
import, no IRC harness (unittest.TestCase so it runs under plain unittest
as well as pytest; same convention as tests/test_webpanel_announce.py).

The load-bearing assertions: each JSONL `source` routes to the right
counter, the 24h window filters by ts, a quiet network still gets its
one-line message, degraded decisions and SpamGuard not-opped matches land
on the problems line, unreadable files are reported without sinking the
rest, no record content (nick/host/term text) can ever reach a message,
and every line stays under MAX_LINE.
"""
import json
import os
import tempfile
import time
import unittest

from plugins.WebPanel import dailysummary
from plugins.WebPanel.dailysummary import (
    MAX_LINE,
    WINDOW_SECS,
    collect,
    iter_records,
    message_for,
)

NOW = 1_800_000_000.0
IN_WINDOW = NOW - 3600
OUT_WINDOW = NOW - WINDOW_SECS - 60


def _shadow(ts=IN_WINDOW, network="libera", event_type="join",
            fused_source="classifier", label_quality="ok"):
    return {"ts": ts, "network": network, "event_type": event_type,
            "source": "limnoria-shadow",
            "fused": {"action": "allow", "source": fused_source},
            "label_quality": label_quality}


def _spamguard(ts=IN_WINDOW, network="libera", outcome="enforced"):
    return {"ts": ts, "network": network, "source": "limnoria-spamguard",
            "outcome": outcome}


def _shild_enforcement(ts=IN_WINDOW, network="libera"):
    return {"ts": ts, "network": network,
            "source": "limnoria-shild-enforcement"}


def _shild_silence(ts=IN_WINDOW, network="libera"):
    return {"ts": ts, "network": network,
            "source": "limnoria-shild-silence"}


def _write_jsonl(path, records):
    with open(path, "w") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")


class CollectTest(unittest.TestCase):
    def test_counts_each_source_per_network(self):
        with tempfile.TemporaryDirectory() as d:
            shadow = os.path.join(d, "shadow.jsonl")
            sg = os.path.join(d, "spamguard.jsonl")
            enf = os.path.join(d, "enf.jsonl")
            sil = os.path.join(d, "sil.jsonl")
            _write_jsonl(shadow, [
                _shadow(network="libera"), _shadow(network="libera"),
                _shadow(network="libera", event_type="message"),
                _shadow(network="undernet"),
            ])
            _write_jsonl(sg, [
                _spamguard(network="libera", outcome="enforced"),
                _spamguard(network="libera", outcome="not-opped"),
                _spamguard(network="libera", outcome="exempt"),
                _spamguard(network="undernet", outcome="enforced"),
            ])
            _write_jsonl(enf, [_shild_enforcement(network="libera")])
            _write_jsonl(sil, [_shild_silence(network="libera"),
                               _shild_silence(network="undernet")])
            stats, errors = collect(
                [shadow, sg, enf, sil], now=NOW)
        self.assertEqual(errors, [])
        lib = stats["libera"]
        self.assertEqual(lib["joins"], 2)
        self.assertEqual(lib["messages"], 1)
        self.assertEqual(lib["spamguard_bans"], 1)
        self.assertEqual(lib["not_opped"], 1)
        self.assertEqual(lib["shild_bans"], 1)
        self.assertEqual(lib["warnings"], 1)
        und = stats["undernet"]
        self.assertEqual(und["joins"], 1)
        self.assertEqual(und["spamguard_bans"], 1)
        self.assertEqual(und["warnings"], 1)
        self.assertEqual(und["shild_bans"], 0)

    def test_window_filters_old_records(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "shadow.jsonl")
            _write_jsonl(p, [_shadow(ts=OUT_WINDOW), _shadow(ts=IN_WINDOW)])
            stats, _ = collect([p], now=NOW)
        self.assertEqual(stats["libera"]["joins"], 1)

    def test_degraded_shadow_rows_counted(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "shadow.jsonl")
            _write_jsonl(p, [
                _shadow(fused_source="degraded"),
                _shadow(label_quality="unusable"),
                _shadow(),
            ])
            stats, _ = collect([p], now=NOW)
        self.assertEqual(stats["libera"]["degraded"], 2)
        self.assertEqual(stats["libera"]["joins"], 3)

    def test_unknown_and_malformed_records_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "mixed.jsonl")
            with open(p, "w") as f:
                f.write("not json\n")
                f.write(json.dumps({"ts": IN_WINDOW, "network": "libera",
                                    "source": "limnoria-observed-moderation"}) + "\n")
                f.write(json.dumps({"ts": IN_WINDOW, "source": "limnoria-shadow"}) + "\n")  # no network
                f.write(json.dumps(_shadow()) + "\n")
            stats, errors = collect([p], now=NOW)
        self.assertEqual(errors, [])
        self.assertEqual(stats["libera"]["joins"], 1)

    def test_missing_file_is_not_an_error(self):
        stats, errors = collect(["/nonexistent/nope.jsonl"], now=NOW)
        self.assertEqual(stats, {})
        self.assertEqual(errors, [])

    def test_unreadable_file_reported_others_still_counted(self):
        with tempfile.TemporaryDirectory() as d:
            good = os.path.join(d, "good.jsonl")
            bad = os.path.join(d, "bad.jsonl")
            _write_jsonl(good, [_shadow()])
            os.mkdir(bad)  # a directory: exists, but iter_records can't read it
            stats, errors = collect([good, bad], now=NOW)
        self.assertEqual(stats["libera"]["joins"], 1)
        self.assertEqual(len(errors), 1)
        self.assertIn("bad.jsonl", errors[0])

    def test_empty_paths_and_non_dict_lines(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.jsonl")
            with open(p, "w") as f:
                f.write("[1,2,3]\n")
                f.write('"str"\n')
            stats, errors = collect([p, "", None], now=NOW)
        self.assertEqual(stats, {})
        self.assertEqual(errors, [])


class IterRecordsTest(unittest.TestCase):
    def test_skips_torn_final_line(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.jsonl")
            with open(p, "w") as f:
                f.write(json.dumps(_shadow()) + "\n")
                f.write('{"ts": 123, "net')  # torn write
            recs = list(iter_records(p))
        self.assertEqual(len(recs), 1)


class MessageForTest(unittest.TestCase):
    def test_full_counts_line(self):
        stats = {"joins": 1234, "messages": 5, "warnings": 2,
                 "shild_bans": 1, "spamguard_bans": 3,
                 "degraded": 0, "not_opped": 0}
        lines = message_for("libera", stats)
        self.assertEqual(len(lines), 1)
        self.assertIn("1,234 joins + 5 messages evaluated", lines[0])
        self.assertIn("2 warnings", lines[0])
        self.assertIn("1 Shild ban", lines[0])
        self.assertIn("3 SpamGuard bans", lines[0])
        self.assertTrue(lines[0].startswith("[daily] libera last 24h:"))

    def test_quiet_network_still_reports(self):
        lines = message_for("undernet", None)
        self.assertEqual(len(lines), 1)
        self.assertIn("quiet", lines[0])
        self.assertIn("0 joins evaluated", lines[0])
        self.assertIn("no warnings or bans", lines[0])

    def test_joins_only_no_messages_fragment(self):
        lines = message_for("libera", {"joins": 87})
        self.assertIn("87 joins evaluated", lines[0])
        self.assertNotIn("messages", lines[0])

    def test_problems_get_second_line(self):
        stats = {"joins": 10, "degraded": 3, "not_opped": 1,
                 "warnings": 0, "shild_bans": 0, "spamguard_bans": 0}
        lines = message_for("libera", stats,
                            errors=["could not read data/x.jsonl"])
        self.assertEqual(len(lines), 2)
        self.assertIn("3 degraded decisions", lines[1])
        self.assertIn("1 SpamGuard match not opped", lines[1])
        self.assertIn("could not read data/x.jsonl", lines[1])
        self.assertTrue(lines[1].startswith("[daily] note:"))

    def test_no_problems_no_second_line(self):
        lines = message_for("libera", {"joins": 1, "warnings": 1})
        self.assertEqual(len(lines), 1)

    def test_singular_plural(self):
        lines = message_for("libera", {"joins": 1, "warnings": 1,
                                       "shild_bans": 1, "spamguard_bans": 1})
        self.assertIn("1 join evaluated", lines[0])
        self.assertIn("1 warning", lines[0])
        self.assertIn("1 Shild ban", lines[0])
        self.assertIn("1 SpamGuard ban.", lines[0])

    def test_network_name_cleaned_and_capped(self):
        lines = message_for("lib\nera", {"joins": 1},
                            errors=["e" * 1000])
        for line in lines:
            self.assertNotIn("\n", line)
            self.assertLessEqual(len(line), MAX_LINE)
        self.assertTrue(lines[0].startswith("[daily] libera"))

    def test_no_user_content_can_appear(self):
        # The summary is counts only: even a hostile record full of spam
        # text produces the same numeric line.
        hostile = _shadow()
        hostile["nick"] = "bad\x01nick"
        hostile["host"] = "203.0.113.66"
        hostile["fused"]["reason"] = "buy cheap stuff now"
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.jsonl")
            _write_jsonl(p, [hostile])
            stats, _ = collect([p], now=NOW)
        line = message_for("libera", stats["libera"])[0]
        self.assertNotIn("203.0.113.66", line)
        self.assertNotIn("cheap", line)
        self.assertNotIn("badnick", line)


if __name__ == "__main__":
    unittest.main()
