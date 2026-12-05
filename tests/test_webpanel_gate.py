"""Pure tests for plugins/WebPanel/gateview.py and the gate page."""
import json

from plugins.WebPanel import gateview, render


def _line(ts=1000.0, applied=True, nick="dave", host="8.8.8.8", rule="ban_not_corroborated"):
    return json.dumps({
        "ts": ts, "network": "libera", "channel": "#c", "nick": nick, "host": host,
        "fused": {"action": "warn", "reason": "r"}, "fused_raw": {"action": "ban"},
        "gate": {"applied": applied, "rule": rule}})


def test_parse_change_only_for_applied_and_never_raises():
    c = gateview.parse_change(_line())
    assert (c.before, c.after, c.rule, c.host) == ("ban", "warn", "ban_not_corroborated", "8.8.8.8")
    assert gateview.parse_change(_line(applied=False)) is None
    for junk in ("", "{", "[]", "null", '{"gate": null}', '{"gate": {"applied": true}}'):
        assert gateview.parse_change(junk) is None


def test_recent_changes_newest_first_capped_and_missing_file(tmp_path):
    p = tmp_path / "s.jsonl"
    p.write_text("\n".join([_line(ts=float(i), nick=f"n{i}") for i in range(30)] + ["torn{"]) + "\n")
    got = gateview.recent_changes(p, n=5)
    assert [c.nick for c in got] == ["n29", "n28", "n27", "n26", "n25"]
    assert gateview.recent_changes(tmp_path / "nope") == []


def test_plain_words_and_unknown_values_pass_through():
    assert "softened" in gateview.rule_text("ban_not_corroborated")
    assert gateview.rule_text("brand_new") == "brand_new"
    assert gateview.signal_text("trust_tier=high").endswith("high")


def _result():
    return {"covered_rows": 1000, "gated": 40, "gate_rate": 0.04, "downgrades": 30,
            "escalations": 10, "rule_counts": {"ban_not_corroborated": 30, "<x>": 10},
            "downgrade_pairs": {"ban->warn": 30}, "evidence_signal_counts": {"dnsbl_hit": 4},
            "pre_phase_1_5_rows": 7}


def test_page_shows_cards_bars_and_escapes_everything():
    change = gateview.parse_change(_line(nick="<b>n</b>", host='"><script>', rule="<i>"))
    html = render.gate_page(_result(), 1000.0, None, [change], "tok", True)
    assert "1,000" in html and "4.0% of checked" in html and "<meter" in html
    assert "ban to warn" in html and "DNS blocklist" in html
    for bad in ("<script>", "<b>n", "<i>", "<x>"):
        assert bad not in html
    assert 'action="/panel/controls/ignore"' in html and 'name="csrf"' in html
    assert " style=" not in html


def test_page_without_result_or_write_access():
    change = gateview.parse_change(_line())
    html = render.gate_page(None, 0, "boom", [change], "", False)
    assert "reload in a few seconds" in html and "boom" in html
    assert "Ignore host" not in html and "dave" in html
    assert "None in the newest part" in render.gate_page(None, 0, None, [], "", False)


def test_every_escalation_rule_counts_as_stricter_not_softened(tmp_path):
    from scripts import gate_report
    rules = [("evidence_corroborated_escalation", "allow", "warn"),
             ("evidence_corroborated_escalation_soft_capped", "allow", "warn"),
             ("evidence_corroborated_escalation_secondary_ban", "allow", "ban"),
             ("evidence_corroborated_escalation_extreme_evidence", "allow", "ban"),
             ("ban_not_corroborated", "ban", "warn"), ("contradicted", "ban", "allow")]
    path = tmp_path / "s.jsonl"
    path.write_text("".join(json.dumps({
        "fused": {"action": after}, "fused_raw": {"action": before},
        "gate": {"applied": True, "rule": rule}}) + "\n" for rule, before, after in rules))
    r = gate_report.analyze(str(path))
    assert (r["gated"], r["escalations"], r["downgrades"], r["escalations_capped"]) == (6, 4, 2, 1)
    for rule, _before, _after in rules:
        assert gateview.rule_text(rule) != rule   # every rule has plain words


def test_stats_summary_is_readable_and_escaped():
    result = {"total_rows": 200, "fused_action": {"allow": 190, "warn": 8, "ban": 2},
              "network_channel": {"libera/<b>": 150}, "event_type": {"join": 200},
              "fused_source": {None: 3}, "degraded_reason": {},
              "top_near_miss_ban": [{"ts": 1.0, "network": "libera", "channel": "#c",
                                     "nick": "<i>", "host": "<script>", "p_ban": 0.41,
                                     "fused_action": "warn"}],
              "repeat_hosts": [{"network_host": "libera:<x>", "count": 4}]}
    html = render.stats_summary(result, 1.0, None)
    assert "<h3>190</h3><p>Allowed</p><p>95.0%</p>" in html
    assert "Closest to a ban" in html and "41%" in html and "Hosts seen again" in html
    assert "When the AI helper" not in html          # empty sections are left out
    for bad in ("<script>", "<b>", "<i>", "<x>"):
        assert bad not in html
    assert "<pre>" not in html and " style=" not in html


def test_stats_summary_before_first_pass_and_with_error():
    html = render.stats_summary(None, 0, "boom")
    assert "check back" in html and "boom" in html


def test_report_text_headings_flags_and_escaping():
    html = render.report_text(
        "# Review <x>\n\n## Flagged hosts\n- FLAG: <script> bad\n- plain <b>\ntail <i>")
    assert "<h2>Review &lt;x&gt;</h2>" in html and "<h2>Flagged hosts</h2>" in html
    assert '<li class="warn">' in html and "FLAG:" not in html
    assert '<li class="info">plain &lt;b&gt;</li>' in html
    for bad in ("<script>", "<b>", "<i>", "<x>"):
        assert bad not in html


def test_report_dates_marks_the_current_day():
    html = render.report_dates(["2026-12-04", "2026-12-03"], "2026-12-04")
    assert "<strong>2026-12-04</strong>" in html
    assert '/panel/report?date=2026-12-03' in html
    assert render.report_dates([], "x") == ""


def test_setting_descriptions_sit_behind_an_info_marker():
    from plugins.WebPanel import settings
    s = settings.setting_by_key("raidmode_threshold")
    html = render.settings_page(
        [("RaidMode", True, [(s, "8", "8", "Joins <b>that</b> count.", "8")])], "tok", "", True)
    assert '<span class="helpmark" tabindex="0"' in html
    assert '<span class="tip">Joins &lt;b&gt;that&lt;/b&gt; count.' in html
    assert "<em>" in html and 'class="cmd-help"' not in html   # note moved into the tip
    assert " style=" not in html


def test_help_marker_style_does_not_hit_info_toned_list_items():
    # ".info" is the tone class of report bullets and dashboard notices; a
    # bare ".info" rule squashed them into narrow columns (2026-12-04).
    import re
    css = render.STYLE_CSS.decode()
    assert not re.search(r"(^|[},])\s*\.info\b", css, re.M)
    assert ".helpmark {" in css
    assert '<li class="info">' in render.report_text("- a plain bullet")
