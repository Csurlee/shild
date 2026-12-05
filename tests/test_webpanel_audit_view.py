"""Unit tests for plugins/WebPanel/audit_view.py -- the pure parsing,
filtering and tail-read behind /panel/audit -- plus the escaping
guarantees of render.audit_page (a hostile actor/IP/detail value must
never inject markup; every cell goes through render.escape).

unittest.TestCase style (not pytest fixtures) so it runs with plain
`python -m unittest` -- pytest is not installed in this environment.
"""
import json
import tempfile
import time
import unittest
from pathlib import Path

from plugins.WebPanel import audit_view, render


def _line(ts=1000.0, action="killswitch_set", actor="admin",
          client_ip="10.0.0.5", detail=None):
    return json.dumps({
        "ts": ts, "action": action, "actor": actor,
        "client_ip": client_ip, "detail": detail or {},
    })


class ParseLineTest(unittest.TestCase):
    def test_valid_line_parses(self):
        row = audit_view.parse_line(_line(detail={"key": "k", "value": True}))
        self.assertIsNotNone(row)
        self.assertEqual(row.ts, 1000.0)
        self.assertEqual(row.action, "killswitch_set")
        self.assertEqual(row.actor, "admin")
        self.assertEqual(row.client_ip, "10.0.0.5")
        self.assertEqual(row.detail, {"key": "k", "value": True})

    def test_torn_and_foreign_lines_parse_to_none(self):
        self.assertIsNone(audit_view.parse_line("{torn partial"))
        self.assertIsNone(audit_view.parse_line("not json"))
        self.assertIsNone(audit_view.parse_line("[1, 2, 3]"))
        self.assertIsNone(audit_view.parse_line(json.dumps({"action": "x"})))
        self.assertIsNone(audit_view.parse_line(json.dumps({"ts": "soon"})))

    def test_non_dict_detail_and_non_string_fields_coerce(self):
        row = audit_view.parse_line(json.dumps({
            "ts": 1.0, "action": 42, "actor": None, "client_ip": ["x"],
            "detail": "not-a-dict",
        }))
        self.assertIsNotNone(row)
        self.assertEqual(row.action, "")
        self.assertEqual(row.actor, "")
        self.assertEqual(row.client_ip, "")
        self.assertEqual(row.detail, {})


class RecentTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "actions.jsonl"

    def test_missing_file_returns_empty(self):
        self.assertEqual(audit_view.recent(self.path, 10), [])

    def test_empty_and_torn_lines_skipped(self):
        self.path.write_text(
            _line(ts=1.0) + "\n" + "{torn" + "\n" + _line(ts=2.0) + "\n")
        rows = audit_view.recent(self.path, 10)
        self.assertEqual([r.ts for r in rows], [2.0, 1.0])

    def test_newest_n_returned_newest_first(self):
        self.path.write_text("".join(
            _line(ts=float(i), action=f"a{i}") + "\n" for i in range(10)))
        rows = audit_view.recent(self.path, 3)
        self.assertEqual([r.action for r in rows], ["a9", "a8", "a7"])

    def test_n_zero_or_negative_returns_empty(self):
        self.path.write_text(_line() + "\n")
        self.assertEqual(audit_view.recent(self.path, 0), [])
        self.assertEqual(audit_view.recent(self.path, -5), [])


class FilterRowsTest(unittest.TestCase):
    def _rows(self):
        now = time.time()
        return [
            audit_view.AuditRow(ts=now - 10, action="term_added",
                                actor="alice", client_ip="1.1.1.1", detail={}),
            audit_view.AuditRow(ts=now - 20, action="killswitch_set",
                                actor="bob", client_ip="2.2.2.2", detail={}),
            audit_view.AuditRow(ts=now - 30 * 86400, action="term_removed",
                                actor="alice", client_ip="1.1.1.1", detail={}),
        ]

    def test_no_filters_returns_all_newest_first(self):
        rows = audit_view.filter_rows(self._rows())
        self.assertEqual([r.action for r in rows],
                         ["term_added", "killswitch_set", "term_removed"])

    def test_action_filter_is_exact(self):
        rows = audit_view.filter_rows(self._rows(), action="term_added")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].actor, "alice")

    def test_actor_filter_is_case_insensitive_substring(self):
        rows = audit_view.filter_rows(self._rows(), actor="AL")
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(r.actor == "alice" for r in rows))

    def test_days_cutoff(self):
        rows = audit_view.filter_rows(self._rows(), days=7)
        self.assertEqual(len(rows), 2)
        rows = audit_view.filter_rows(self._rows(), days=0)
        self.assertEqual(len(rows), 3)

    def test_empty_string_filters_treated_as_unset(self):
        rows = audit_view.filter_rows(self._rows(), action="", actor="")
        self.assertEqual(len(rows), 3)


class FormatDetailTest(unittest.TestCase):
    def test_empty_and_non_dict(self):
        self.assertEqual(audit_view.format_detail({}), "")
        self.assertEqual(audit_view.format_detail(None), "")
        self.assertEqual(audit_view.format_detail("x"), "")

    def test_key_value_pairs(self):
        self.assertEqual(
            audit_view.format_detail({"key": "shild_kill_switch", "value": False}),
            'key=shild_kill_switch value=false')

    def test_values_truncated_to_120_chars(self):
        long_value = "x" * 200
        out = audit_view.format_detail({"term": long_value})
        value = out.split("=", 1)[1]
        self.assertEqual(len(value), audit_view.DETAIL_VALUE_MAX + 3)  # + "..."
        self.assertTrue(value.endswith("..."))


class AuditPageRenderTest(unittest.TestCase):
    def _row(self, **kw):
        base = dict(ts=1000.0, action="killswitch_set", actor="admin",
                    client_ip="10.0.0.5", detail={})
        base.update(kw)
        return audit_view.AuditRow(**base)

    def test_escapes_hostile_actor_ip_and_detail(self):
        row = self._row(
            actor='"><script>alert(1)</script>',
            client_ip="1.2.3.4",
            detail={"term": '"><img src=x onerror=alert(2)>'},
        )
        html_out = render.audit_page(
            [row], matched_count=1, max_rows=200,
            filters={"action": "", "actor": "", "days": 0},
            actions=["killswitch_set"],
        )
        self.assertNotIn("<script>", html_out)
        self.assertNotIn("<img", html_out)
        self.assertIn("&lt;script&gt;", html_out)

    def test_empty_state_and_count(self):
        html_out = render.audit_page(
            [], matched_count=0, max_rows=200,
            filters={"action": "", "actor": "", "days": 0}, actions=[])
        self.assertIn("No audit entries", html_out)

        html_out = render.audit_page(
            [self._row()], matched_count=5, max_rows=2,
            filters={"action": "killswitch_set", "actor": "ad",
                     "days": 7},
            actions=["killswitch_set", "term_added"])
        self.assertIn("5 row(s) matched", html_out)
        self.assertIn("page cap 2", html_out)
        # The current filter selections are re-rendered selected/filled.
        self.assertIn('value="killswitch_set" selected', html_out)
        self.assertIn('value="ad"', html_out)


if __name__ == "__main__":
    unittest.main()
