"""Pure tests for the panel's Devin tab: plugins/WebPanel/devinview.py and
render.devin_page. No real devin run and no network."""
import json
import subprocess

from plugins.WebPanel import devinview, render

LOGGED_IN = "Logged in (via Devin).\n\nUser:\n  Email:  someone@example.org\n"


def _fake_run(stdout="", code=0, error=None):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        if error:
            raise error
        return subprocess.CompletedProcess(argv, code, stdout, "")
    run.calls = calls
    return run


def _check(**kw):
    defaults = dict(binary="/bin/sh", run=_fake_run(LOGGED_IN),
                    reach=lambda: True)
    defaults.update(kw)
    return devinview.check(**defaults)


def test_online_needs_login_and_reachable_api():
    assert _check() == (True, "")
    run = _fake_run(LOGGED_IN)
    _check(run=run)
    assert run.calls == [["/bin/sh", "auth", "status"]]  # no model call


def test_offline_reasons():
    assert _check(binary="/no/such/devin") == (False, "the devin program is not installed")
    assert _check(run=_fake_run("Not logged in.\n")) == (False, "not logged in")
    assert _check(run=_fake_run(error=subprocess.TimeoutExpired("devin", 1))) == (
        False, "the login check did not answer")
    assert _check(reach=lambda: False) == (False, "api.devin.ai cannot be reached")


def test_check_never_returns_account_details():
    for result in (_check(), _check(run=_fake_run("boom someone@example.org", 1))):
        assert "example.org" not in repr(result)


def test_status_is_cached_for_a_minute():
    seen = []
    cache = devinview.Cache(lambda: seen.append(1) or (True, ""))
    cache.get(now=1000.0)
    cache.get(now=1059.0)
    assert len(seen) == 1
    cache.get(now=1061.0)
    assert len(seen) == 2


def _record(ts, **kw):
    base = {"ts": ts, "network": "undernet", "channel": "#a", "nick": "n",
            "host": "h.example", "bot_action": "warn", "ok": True,
            "action": "ban", "confidence": 0.82, "reason": "listed host",
            "error": ""}
    base.update(kw)
    return base


def test_recent_is_newest_first_and_skips_bad_lines(tmp_path):
    path = tmp_path / "d.jsonl"
    path.write_text(json.dumps(_record(1.0)) + "\n{broken\n[1]\n"
                    + json.dumps(_record(2.0)) + "\n")
    assert [r["ts"] for r in devinview.recent(path, 10)] == [2.0, 1.0]
    assert [r["ts"] for r in devinview.recent(path, 1)] == [2.0]
    assert devinview.recent(tmp_path / "none.jsonl", 10) == []


def test_page_shows_status_decisions_and_failures():
    rows = [_record(2.0), _record(1.0, ok=False, action=None, confidence=None,
                                  error="timeout")]
    page = render.devin_page(True, "", True, rows)
    assert "online" in page and "second opinions: on" in page
    assert "ban (82%)" in page and "failed: timeout" in page and "listed host" in page
    off = render.devin_page(False, "not logged in", False, [])
    assert "offline" in off and "not logged in" in off
    assert "second opinions: off" in off and "No answers logged yet" in off


def test_page_escapes_logged_values():
    page = render.devin_page(True, "", True, [_record(
        "bad", nick="<script>", reason='"><img src=x>', confidence="x")])
    assert "<script>" not in page and "<img" not in page


def test_marks_are_kept_per_answer_and_can_change(tmp_path):
    log = tmp_path / "devin_advice.jsonl"
    log.write_text(json.dumps(_record(1.0)) + "\n")
    path = devinview.reviews_path(log)
    assert path == tmp_path / "devin_reviews.jsonl"
    assert devinview.load_reviews(path) == {}
    key = devinview.review_key(_record(1.0))
    assert devinview.find(log, key, 100)["host"] == "h.example"
    assert devinview.find(log, "9.0|h.example", 100) is None
    devinview.add_review(path, key, "allow", "me", now=5.0)
    devinview.add_review(path, key, "ban", "me", now=6.0)
    assert devinview.load_reviews(path) == {key: "ban"}
    assert log.read_text().count("\n") == 1  # the answer log is not touched


def test_page_has_buttons_marks_and_counts():
    rows = [_record(2.0), _record(1.0),
            _record(0.5, ok=False, action=None, confidence=None, error="timeout")]
    reviews = {devinview.review_key(rows[0]): "warn"}
    page = render.devin_page(True, "", True, rows, token="tok", reviews=reviews)
    assert page.count('action="/panel/controls/devin/review"') == 2  # not the failure
    assert "<strong>warn (Devin wrong)</strong>" in page
    assert "Your marks: Devin right 0, wrong 1, not marked 1." in page
    assert "<form" not in render.devin_page(True, "", True, rows, reviews=reviews)


def test_overview_lists_answers_with_marks():
    rows = [_record(2.0, banned=True), _record(1.0, nick="<script>")]
    html = render.devin_recent_section(rows, {devinview.review_key(rows[0]): "ban"})
    assert "then banned by Devin" in html and "<td>ban (Devin right)</td>" in html
    assert 'href="/panel/devin"' in html and "<script>" not in html
    assert "No answers logged yet" in render.devin_recent_section([], {})
