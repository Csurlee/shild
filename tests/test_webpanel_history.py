"""Unit tests for plugins/WebPanel/history.py -- the pure parsing,
dedup and filtering behind /panel/history -- plus the escaping
guarantees of render.history_page (a hostile nick/host/term must never
inject markup; every cell goes through render.escape).
"""
import json
import time

from plugins.WebPanel import history, render


def _spamguard_line(ts=1000.0, outcome="enforced", nick="spammer",
                    host="203.0.113.9", term="viagra", field="word",
                    via="native", network="libera", channel="#windrop", **extra):
    rec = {
        "schema_version": 2,
        "source": "limnoria-spamguard",
        "ts": ts,
        "network": network,
        "channel": channel,
        "target": {"nick": nick, "ident": "~spammer", "host": host},
        "field": field,
        "term": term,
        "term_id": 7,
        "outcome": outcome,
        "via": via,
    }
    rec.update(extra)
    return json.dumps(rec)


def _shadow_line(ts=1000.0, action="ban", would_have_acted=True,
                 nick="drone", host="198.51.100.4", network="libera",
                 channel="#windrop", reason="bad host", **extra):
    rec = {
        "schema_version": 2,
        "source": "limnoria-shadow",
        "ts": ts,
        "network": network,
        "channel": channel,
        "event_type": "join",
        "nick": nick,
        "ident": "~drone",
        "host": host,
        "account": None,
        "fused": {"action": action, "confidence": 0.9,
                  "source": "classifier", "reason": reason},
        "would_have_acted": would_have_acted,
        "label_quality": "ok",
    }
    rec.update(extra)
    return json.dumps(rec)


def _enforcement_line(ts=1000.0, nick="drone", host="198.51.100.4",
                      network="libera", channel="#windrop", via="native",
                      ban_id=42, **extra):
    rec = {
        "schema_version": 2,
        "source": "limnoria-shild-enforcement",
        "id": ban_id,
        "ts": ts,
        "network": network,
        "channel": channel,
        "target": {"nick": nick, "ident": "~drone", "host": host},
        "ban_mask": f"*!*@{host}",
        "reason": f"SHILD: {host} proxy (score: 0.9) [ID: {ban_id}]",
        "duration_secs": 3600,
        "unban_at": ts + 3600,
        "via": via,
        "fused_decision": {"action": "ban", "confidence": 0.9,
                           "source": "classifier", "reason": "bad host"},
    }
    rec.update(extra)
    return json.dumps(rec)


def _silence_line(ts=1000.0, nick="drone", host="198.51.100.4",
                  network="libera", channel="#windrop", mode_char="q", **extra):
    rec = {
        "schema_version": 1,
        "source": "limnoria-shild-silence",
        "ts": ts,
        "network": network,
        "channel": channel,
        "target": {"nick": nick, "ident": "~drone", "host": host},
        "mask": f"*!*@{host}",
        "mode_char": mode_char,
        "reason": "SHILD: suspicious",
        "duration_secs": 3600,
        "expires_at": ts + 3600,
        "fused_decision": {"action": "warn", "confidence": 0.7,
                           "source": "classifier", "reason": "suspicious"},
    }
    rec.update(extra)
    return json.dumps(rec)


# ---- parse_spamguard_line ----

def test_parse_spamguard_enforced_is_action():
    row = history.parse_spamguard_line(_spamguard_line(outcome="enforced"))
    assert row is not None
    assert row.is_action is True
    assert row.action == "kban"
    assert row.plugin == "SpamGuard"
    assert row.outcome == "enforced"
    assert row.nick == "spammer"
    assert row.host == "203.0.113.9"
    assert row.detail == "word: viagra"
    assert row.via == "native"


def test_parse_spamguard_non_action_outcomes():
    # (ignored-host and host-watch have their own labels, tested below)
    for outcome in ("killswitch", "exempt", "not-opped",
                    "observe-only", "outside-window"):
        row = history.parse_spamguard_line(_spamguard_line(outcome=outcome))
        assert row is not None
        assert row.is_action is False
        assert row.action == "would kban"
        assert row.outcome == outcome


def test_parse_spamguard_observed_is_not_would_kban():
    # QUIT/PART reason matches can never enforce -- the user is already
    # gone -- so "would kban" would be a lie.
    row = history.parse_spamguard_line(_spamguard_line(outcome="observed"))
    assert row.action == "observe only"
    assert row.is_action is False


def test_parse_spamguard_x_via_preserved():
    row = history.parse_spamguard_line(_spamguard_line(via="x"))
    assert row.via == "x"


def test_parse_spamguard_malformed_lines():
    assert history.parse_spamguard_line("not json") is None
    assert history.parse_spamguard_line('{"ts": 1.0}') is None  # no net/channel
    assert history.parse_spamguard_line(json.dumps({"ts": "soon"})) is None
    assert history.parse_spamguard_line("[1,2,3]") is None
    assert history.parse_spamguard_line('{"ts": 1.0, "truncated') is None


# ---- parse_shild_line ----

def test_parse_shild_shadow_ban_is_non_action():
    row = history.parse_shild_line(_shadow_line(action="ban"))
    assert row is not None
    assert row.is_action is False
    assert row.action == "would ban"
    assert row.outcome == "ban"
    assert row.plugin == "Shild"
    assert row.detail == "bad host"
    # Shadow records carry nick/host at top level, NOT in a target{} --
    # a regression here once left both empty and broke dedupe silently.
    assert row.nick == "drone"
    assert row.host == "198.51.100.4"


def test_parse_shild_shadow_allow_is_non_action():
    row = history.parse_shild_line(_shadow_line(action="allow",
                                                would_have_acted=False))
    assert row.is_action is False
    assert row.action == "allow"


def test_parse_shild_shadow_ignored_label():
    row = history.parse_shild_line(
        _shadow_line(action="allow", would_have_acted=False,
                     label_quality="ignored"))
    assert row.outcome == "ignored"


def test_parse_shild_enforcement_is_kban_action():
    row = history.parse_shild_line(_enforcement_line())
    assert row is not None
    assert row.is_action is True
    assert row.action == "kban"
    assert row.outcome == "enforced"
    assert row.detail.startswith("SHILD:")
    assert row.via == "native"


def test_parse_shild_enforcement_x_via():
    row = history.parse_shild_line(_enforcement_line(via="x"))
    assert row.via == "x"


def test_parse_shild_silence_quiet_and_ban():
    row = history.parse_shild_line(_silence_line(mode_char="q"))
    assert row.is_action is True
    assert row.action == "quiet"
    row = history.parse_shild_line(_silence_line(mode_char="b"))
    assert row.action == "ban"


def test_parse_shild_enforcement_carries_ban_id():
    row = history.parse_shild_line(_enforcement_line(ban_id=42))
    assert row.ban_id == 42
    # Silence records have no id -- warn-tier rows never get review buttons.
    assert history.parse_shild_line(_silence_line(mode_char="b")).ban_id is None
    # A missing/non-int id degrades to None rather than breaking the row.
    assert history.parse_shild_line(_enforcement_line(id=None)).ban_id is None


def test_parse_shild_ignores_foreign_sources():
    # Observed moderation is someone ELSE's action -- never this page's
    # data, even though it lives in a sibling JSONL Shild writes.
    rec = {"source": "limnoria-observed-moderation", "ts": 1.0,
           "network": "libera", "channel": "#x"}
    assert history.parse_shild_line(json.dumps(rec)) is None
    assert history.parse_shild_line(_spamguard_line()) is None  # wrong parser


def test_parse_shild_malformed_lines():
    assert history.parse_shild_line("garbage") is None
    assert history.parse_shild_line('{"ts": 1.0, "source": "limnoria-shadow"}') is None


# ---- read_rows (bounded tail) ----

def test_read_rows_parses_valid_skips_bad(tmp_path):
    p = tmp_path / "log.jsonl"
    p.write_text(
        _spamguard_line(ts=1.0) + "\n"
        + "{broken\n"
        + _spamguard_line(ts=2.0, outcome="killswitch") + "\n"
    )
    rows = history.read_rows(str(p), history.parse_spamguard_line)
    assert [r.ts for r in rows] == [1.0, 2.0]


def test_read_rows_missing_file_empty(tmp_path):
    assert history.read_rows(str(tmp_path / "nope.jsonl"),
                             history.parse_spamguard_line) == []


def test_read_rows_respects_line_cap(tmp_path):
    p = tmp_path / "log.jsonl"
    p.write_text("".join(
        _spamguard_line(ts=float(i)) + "\n" for i in range(10)))
    rows = history.read_rows(str(p), history.parse_spamguard_line,
                             max_lines=3, max_bytes=10_000_000)
    # tail_lines returns the LAST n lines, oldest-first within the window
    assert [r.ts for r in rows] == [7.0, 8.0, 9.0]


def test_read_rows_respects_byte_cap(tmp_path):
    p = tmp_path / "log.jsonl"
    lines = [_spamguard_line(ts=float(i)) for i in range(10)]
    p.write_text("\n".join(lines) + "\n")
    # One line's worth of bytes + a bit -- must not read the whole file.
    one_line_bytes = len(lines[0]) + 1
    rows = history.read_rows(str(p), history.parse_spamguard_line,
                             max_lines=100, max_bytes=one_line_bytes + 5)
    assert len(rows) <= 2  # at most ~2 lines fit in the byte window


# ---- dedupe_shadow_actions ----

def _row(**kw):
    defaults = dict(ts=1000.0, network="libera", channel="#windrop",
                    nick="n", host="h", plugin="Shild", action="kban",
                    detail="", outcome="enforced", is_action=True)
    defaults.update(kw)
    return history.Row(**defaults)


def test_dedupe_drops_shadow_row_covered_by_action():
    shadow = _row(is_action=False, plugin="Shild", action="would ban",
                  outcome="ban", host="198.51.100.4", ts=1000.0)
    action = _row(is_action=True, plugin="Shild", action="kban",
                  outcome="enforced", host="198.51.100.4", ts=1000.5)
    spam = _row(is_action=False, plugin="SpamGuard", outcome="killswitch",
                host="198.51.100.4", ts=1000.2)
    out = history.dedupe_shadow_actions([shadow, action, spam])
    assert shadow not in out
    assert action in out
    assert spam in out  # only Shild shadow rows are deduped


def test_dedupe_keeps_shadow_row_outside_window():
    shadow = _row(is_action=False, plugin="Shild", outcome="ban",
                  host="198.51.100.4", ts=1000.0)
    action = _row(is_action=True, plugin="Shild", host="198.51.100.4",
                  ts=1000.0 + history._ACTION_MATCH_WINDOW + 1)
    out = history.dedupe_shadow_actions([shadow, action])
    assert shadow in out


def test_dedupe_different_host_not_covered():
    shadow = _row(is_action=False, plugin="Shild", outcome="ban",
                  host="198.51.100.4", ts=1000.0)
    action = _row(is_action=True, plugin="Shild", host="203.0.113.1", ts=1000.1)
    out = history.dedupe_shadow_actions([shadow, action])
    assert len(out) == 2


def test_dedupe_no_actions_is_identity():
    rows = [_row(is_action=False, plugin="Shild", outcome="ban")]
    assert history.dedupe_shadow_actions(rows) == rows


# ---- filter_rows ----

def _mixed_rows():
    return [
        history.parse_spamguard_line(_spamguard_line(
            ts=100.0, outcome="enforced", nick="sg1", network="libera",
            channel="#windrop")),
        history.parse_spamguard_line(_spamguard_line(
            ts=200.0, outcome="killswitch", nick="sg2", network="undernet",
            channel="#windrop")),
        history.parse_shild_line(_enforcement_line(
            ts=300.0, nick="sh1", host="198.51.100.9")),
        history.parse_shild_line(_silence_line(ts=400.0, nick="sh2",
                                               host="198.51.100.10")),
        history.parse_shild_line(_shadow_line(
            ts=500.0, action="warn", would_have_acted=True, nick="sh3",
            host="198.51.100.11")),
    ]


def test_filter_rows_newest_first():
    rows = history.filter_rows(_mixed_rows(), now=1000.0)
    assert [r.ts for r in rows] == [500.0, 400.0, 300.0, 200.0, 100.0]


def test_filter_rows_hides_non_actions_by_default_off():
    rows = history.filter_rows(_mixed_rows(), include_non_actions=False,
                               now=1000.0)
    assert all(r.is_action for r in rows)
    assert {r.plugin for r in rows} == {"SpamGuard", "Shild"}
    assert len(rows) == 3  # sg enforced + shild kban + shild quiet


def test_filter_rows_include_non_actions_shows_all():
    rows = history.filter_rows(_mixed_rows(), include_non_actions=True,
                               now=1000.0)
    assert len(rows) == 5


def test_filter_rows_by_plugin_network_channel_outcome():
    rows = _mixed_rows()
    assert len(history.filter_rows(rows, plugin="SpamGuard", now=1000.0)) == 2
    assert len(history.filter_rows(rows, network="undernet", now=1000.0)) == 1
    assert len(history.filter_rows(rows, channel="#windrop", now=1000.0)) == 5
    assert len(history.filter_rows(rows, channel="#other", now=1000.0)) == 0
    assert len(history.filter_rows(rows, outcome="killswitch", now=1000.0)) == 1
    assert len(history.filter_rows(rows, outcome="enforced",
                                   include_non_actions=False, now=1000.0)) == 3


def test_filter_rows_days_window():
    rows = _mixed_rows()  # ts values are 100..500
    # cutoff = now - days*86400; rows with ts >= cutoff survive.
    # now=1000, days=1 -> cutoff far in the past -> everything passes.
    assert len(history.filter_rows(rows, days=1, now=1000.0)) == 5
    # now=86650, days=1 -> cutoff=250 -> only ts 300/400/500 survive.
    recent = history.filter_rows(rows, days=1, now=86650.0)
    assert [r.ts for r in recent] == [500.0, 400.0, 300.0]
    # days=0/None means no cutoff at all.
    assert history.filter_rows(rows, days=0, now=1000.0) == \
        history.filter_rows(rows, now=1000.0)


# ---- render.history_page escaping ----

def _filters(**kw):
    base = {"network": "", "channel": "", "plugin": "", "outcome": "",
            "days": 0, "include": False}
    base.update(kw)
    return base


def test_history_page_empty_is_note_not_error():
    html = render.history_page([], matched_count=0, max_rows=200,
                               filters=_filters(), options={})
    assert "No matching entries" in html
    assert "<table>" not in html


def test_history_page_escapes_hostile_fields():
    evil = '<script>alert(1)</script>'
    row = history.Row(
        ts=1000.0, network="libera", channel="#windrop", nick=evil,
        host=evil, plugin="SpamGuard", action="kban",
        detail=f'<img src=x onerror="{evil}">', outcome="enforced",
        is_action=True)
    html = render.history_page([row], matched_count=1, max_rows=200,
                               filters=_filters(), options={})
    assert "<script>" not in html
    assert "<img" not in html
    assert "&lt;script&gt;" in html


def test_history_page_marks_non_actions():
    action = history.Row(ts=2.0, network="n", channel="#c", nick="a",
                         host="h", plugin="SpamGuard", action="kban",
                         detail="", outcome="enforced", is_action=True)
    non = history.Row(ts=1.0, network="n", channel="#c", nick="b",
                      host="h2", plugin="SpamGuard", action="would kban",
                      detail="", outcome="killswitch", is_action=False)
    html = render.history_page([action, non], matched_count=2, max_rows=200,
                               filters=_filters(include=True), options={})
    assert 'class="history-would"' in html
    assert "would kban" in html


def test_history_page_reports_cap():
    rows = [history.Row(ts=float(i), network="n", channel="#c", nick="x",
                        host="h", plugin="SpamGuard", action="kban",
                        detail="", outcome="enforced", is_action=True)
            for i in range(3)]
    # matched_count larger than shown rows -> cap note rendered
    html = render.history_page(rows[:1], matched_count=3, max_rows=1,
                               filters=_filters(), options={})
    assert "showing the first 1" in html
    assert "page cap 1" in html


def test_history_page_filter_form_escapes_option_values():
    evil = '"><script>'
    options = {"network": [evil], "channel": [], "plugin": ["SpamGuard"],
               "outcome": []}
    html = render.history_page([], matched_count=0, max_rows=200,
                               filters=_filters(), options=options)
    assert "<script>" not in html
    assert "&quot;&gt;&lt;script&gt;" in html


def test_history_page_include_checkbox_state():
    html = render.history_page([], matched_count=0, max_rows=200,
                               filters=_filters(include=True), options={})
    assert 'name="include" value="1" checked' in html


# ---- Right/Wrong review buttons (/panel/history) ----

def _shild_ban_row(ban_id=42, **kw):
    defaults = dict(ts=1000.0, network="libera", channel="#windrop",
                    nick="drone", host="198.51.100.4", plugin="Shild",
                    action="kban", detail="SHILD: ...", outcome="enforced",
                    is_action=True, via="native", ban_id=ban_id)
    defaults.update(kw)
    return history.Row(**defaults)


def test_review_buttons_only_for_shild_bans_with_token():
    page = render.history_page([_shild_ban_row()], 1, 200, _filters(), {},
                               review_token="tok")
    assert "/panel/controls/history/review" in page
    assert 'name="ban_id" value="42"' in page
    assert 'name="verdict" value="right"' in page
    assert 'name="verdict" value="wrong"' in page
    # No token (write disabled / Shild not loaded) -> no buttons.
    assert "/panel/controls/history/review" not in render.history_page(
        [_shild_ban_row()], 1, 200, _filters(), {}, review_token="")
    # SpamGuard rows and id-less Shild rows never get buttons.
    sg = _shild_ban_row(ban_id=None, plugin="SpamGuard")
    assert "/panel/controls/history/review" not in render.history_page(
        [sg], 1, 200, _filters(), {}, review_token="tok")


def test_review_verdict_display_replaces_buttons():
    reviews = {42: {"verdict": "allow", "reviewer": "paneladmin",
                    "note": "a friend"}}
    page = render.history_page([_shild_ban_row()], 1, 200, _filters(), {},
                               review_token="tok", reviews=reviews)
    assert "/panel/controls/history/review" not in page
    assert "marked wrong by paneladmin" in page
    assert "a friend" in page
    # "ban" verdict displays as "correct".
    reviews = {42: {"verdict": "ban", "reviewer": "op", "note": ""}}
    page = render.history_page([_shild_ban_row()], 1, 200, _filters(), {},
                               review_token="tok", reviews=reviews)
    assert "marked correct by op" in page


def test_review_cell_escapes_reviewer_and_note():
    reviews = {42: {"verdict": "ban", "reviewer": '"><script>',
                    "note": '<img src=x>'}}
    page = render.history_page([_shild_ban_row()], 1, 200, _filters(), {},
                               review_token="tok", reviews=reviews)
    assert "<script>" not in page and "<img" not in page


def test_review_verdicts_reads_latest_per_ban(tmp_path):
    p = tmp_path / "human_reviews.jsonl"
    p.write_text("\n".join([
        json.dumps({"ban_id": 1, "verdict": "ban", "reviewer": "a"}),
        "{broken",
        json.dumps({"ban_id": 1, "verdict": "allow", "reviewer": "b",
                    "note": "n"}),
        json.dumps({"ban_id": "x", "verdict": "ban"}),  # non-int id skipped
        json.dumps({"verdict": "ban"}),                  # no id skipped
    ]) + "\n")
    got = history.review_verdicts(str(p))
    assert got == {1: {"verdict": "allow", "reviewer": "b", "note": "n"}}
    assert history.review_verdicts(str(tmp_path / "missing.jsonl")) == {}


def test_spamguard_host_watch_and_ignored_host_are_not_would_kban():
    import json
    from plugins.WebPanel import history
    for outcome, expected in (("host-watch", "watching"), ("ignored-host", "ignored")):
        line = json.dumps({"ts": 1.0, "network": "n", "channel": "#c", "outcome": outcome,
                           "target": {"nick": "x", "host": "h"}, "term": "t", "field": "f"})
        row = history.parse_spamguard_line(line)
        assert row.action == expected and row.is_action is False


def test_history_forms_carry_the_current_filters():
    page = render.history_page([_shild_ban_row()], 1, 200,
                               _filters(plugin="Shild", days=7, include=True), {},
                               undo_token="u", review_token="tok")
    back = 'name="back" value="plugin=Shild&amp;days=7&amp;include=1"'
    assert page.count(back) == 2  # the Undo form and the Right/Wrong form


def test_return_filters_keep_only_known_fields():
    kept = history.return_filters(
        "plugin=Shild&channel=%23a&flash=x&arg=y&next=http%3A%2F%2Fevil&days=")
    assert kept == {"plugin": "Shild", "channel": "#a"}
    assert history.return_filters("//evil.example/panel") == {}
    assert history.return_filters("") == {}


# ---- ban IDs and allow reviews ----

def _allow_row(**kw):
    defaults = dict(ts=2000.5, network="libera", channel="#windrop",
                    nick="guest", host="203.0.113.9", plugin="Shild",
                    action="allow", detail="", outcome="allow",
                    is_action=False)
    defaults.update(kw)
    return history.Row(**defaults)


def test_sort_by_id_puts_ids_first_then_newest():
    rows = [_allow_row(ts=5.0), _shild_ban_row(ban_id=3, ts=9.0),
            _allow_row(ts=7.0), _shild_ban_row(ban_id=8, ts=1.0)]
    assert [(r.ban_id, r.ts) for r in history.sort_by_id(rows)] == [
        (8, 1.0), (3, 9.0), (None, 7.0), (None, 5.0)]


def test_id_filter_and_return_filters():
    rows = [_shild_ban_row(ban_id=3), _shild_ban_row(ban_id=8), _allow_row()]
    assert [r.ban_id for r in history.filter_rows(rows, ban_id=8, now=3000.0)] == [8]
    assert history.return_filters("id=8&include=1&x=y") == {"id": "8", "include": "1"}


def test_id_column_comes_before_time_and_filter_is_kept():
    page = render.history_page([_shild_ban_row(ban_id=42)], 1, 200,
                               _filters(id=42), {}, review_token="tok")
    assert "<th>ID</th><th>time</th>" in page and "<td>42</td>" in page
    assert 'name="id" min="1" value="42"' in page
    assert 'name="back" value="id=42' in page


def test_only_shild_allows_get_allow_buttons():
    page = render.history_page([_allow_row()], 1, 200, _filters(include=True),
                               {}, review_token="tok")
    assert "/panel/controls/history/allowreview" in page
    assert "Should ban" in page
    for other in (_allow_row(outcome="ignored"), _allow_row(plugin="SpamGuard"),
                  _allow_row(action="would warn", outcome="warn"),
                  _shild_ban_row()):
        assert "allowreview" not in render.history_page(
            [other], 1, 200, _filters(), {}, review_token="tok")
    assert "allowreview" not in render.history_page(
        [_allow_row()], 1, 200, _filters(), {})


def test_allow_mark_round_trip_leaves_ban_verdicts_alone(tmp_path):
    path = tmp_path / "human_reviews.jsonl"
    row = _allow_row()
    path.write_text(
        json.dumps(history.allow_review_record(row, "warn", "me", 1.0)) + "\n"
        + json.dumps(history.allow_review_record(row, "ban", "me", 2.0)) + "\n")
    key = history.row_key(row.network, row.channel, row.host, row.ts)
    assert history.allow_reviews(path) == {key: "ban"}
    assert history.review_verdicts(path) == {}
    page = render.history_page([row], 1, 200, _filters(), {},
                               allow_marks=history.allow_reviews(path))
    assert "marked: should ban" in page


def test_allow_mark_feeds_the_training_script():
    from scripts import reviews_to_training
    record = history.allow_review_record(_allow_row(), "ban", "me", 1.0)
    assert record["target_ts"] == 2000.5 and record["verdict"] == "ban"
    assert reviews_to_training._match_key(
        record["network"], record["channel"], record["host"])
