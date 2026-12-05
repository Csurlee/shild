"""Pure tests for plugins/WebPanel/dashboard.py and render.dashboard_section."""
from plugins.WebPanel import dashboard, history, render

NOW = 1000.0


def _snap(**kw):
    net = {"network": "libera", "connected": True, "nick": "shild", "wanted": "shild",
           "channels": [{"name": "#a", "opped": True, "users": 5}]}
    net.update(kw)
    return {"taken_at": NOW - 10, "networks": [net], "raids": []}


def test_all_clear_when_everything_is_fine():
    assert dashboard.alerts(_snap(), NOW) == []


def test_no_snapshot_yet_is_a_warning_not_an_error():
    out = dashboard.alerts(None, NOW)
    assert out and out[0][0] == "warn"


def test_disconnected_network_is_bad_and_hides_nick_and_op_noise():
    out = dashboard.alerts(_snap(connected=False, nick="x", wanted="y"), NOW)
    assert out == [("bad", "libera: not connected.")]


def test_wrong_nick_is_a_warning_and_case_is_ignored():
    assert dashboard.alerts(_snap(nick="SHILD"), NOW) == []
    out = dashboard.alerts(_snap(nick="shild`"), NOW)
    assert out == [("warn", "libera: the bot is on nick shild`, not shild.")]


def test_not_opped_channels_are_info_and_capped_in_the_text():
    chans = [{"name": f"#c{i}", "opped": False, "users": 1} for i in range(9)]
    out = dashboard.alerts(_snap(channels=chans), NOW)
    assert len(out) == 1 and out[0][0] == "info"
    assert "#c0" in out[0][1] and "and 3 more" in out[0][1]


def test_active_raid_is_bad_and_sorted_first():
    snap = _snap(nick="other")
    snap["raids"] = [("libera", "#a", NOW - 30)]
    out = dashboard.alerts(snap, NOW)
    assert [lvl for lvl, _ in out] == ["bad", "warn"]
    assert "30s" in out[0][1]


def test_stale_snapshot_is_flagged():
    snap = _snap()
    snap["taken_at"] = NOW - 1000
    out = dashboard.alerts(snap, NOW, refresh_secs=60)
    assert any("old" in t for _, t in out)


def test_dashboard_section_renders_escaped_and_complete():
    snap = _snap(network="<b>net</b>", nick="shild`", wanted="shild")
    row = history.Row(ts=1.0, network="n", channel="#c", nick="<i>x</i>", host="h",
                      plugin="SpamGuard", action="kban", detail="d", outcome="enforced",
                      is_action=True)
    html = render.dashboard_section(
        snap, dashboard.alerts(snap, NOW), [("Kill <switch>", "OFF (live)", "switch-armed")],
        [row], NOW)
    for raw in ("<b>net</b>", "<i>x</i>", "<switch>"):
        assert raw not in html
    assert "Needs attention" in html and "Networks" in html and "Protection" in html
    assert "Recent actions" in html and 'class="card warn"' in html


def test_dashboard_section_with_no_data_degrades():
    html = render.dashboard_section(None, dashboard.alerts(None, NOW), [], [], NOW)
    assert "No network status yet" in html and "No protection plugins loaded" in html
    assert "No kicks or bans" in html


def test_watchdog_problems_are_listed_without_repeating_nick_or_connection():
    from plugins.WebPanel import dashboard
    snap = {"taken_at": 1000.0, "networks": [], "raids": [], "watchdog": [
        ("undernet", "not logged in to X", 900.0),
        ("libera", "nick is 'shild`', configured nick is 'shild'", 900.0),
        ("libera", "connection is down", 900.0)]}
    got = dashboard.alerts(snap, 1000.0)
    assert got == [("warn", "undernet: not logged in to X (watchdog, for 100s).")]
