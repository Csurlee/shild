"""Pure tests for plugins/WebPanel/undo.py and the history page's Undo button."""
from plugins.WebPanel import history, render, undo


def test_select_masks_matches_exact_and_wildcard_hosts_case_insensitively():
    bans = ["*!*@203.0.113.9", "*!~u@Bad.Example.NET", "*!*@*.example.net", "*!*@other.host"]
    got = undo.select_ban_masks(bans, "bad.example.net")
    assert got == sorted(["*!~u@Bad.Example.NET", "*!*@*.example.net"])
    assert undo.select_ban_masks(bans, "203.0.113.9") == ["*!*@203.0.113.9"]


def test_select_masks_never_selects_catch_all_masks():
    assert undo.select_ban_masks(["*!*@*", "*!*@*.*", "*!*@?"], "anything.example") == []


def test_select_masks_ignores_masks_without_a_host_and_caps_the_count():
    assert undo.select_ban_masks(["nonsense", "*!*"], "h.example") == []
    many = [f"*!u{i}@h.example" for i in range(20)]
    assert len(undo.select_ban_masks(many, "h.example")) == 5


def test_valid_target_accepts_normal_values_and_refuses_odd_ones():
    assert undo.valid_target("libera", "#chan", "203.0.113.9")
    assert undo.valid_target("undernet", "#Erdely", "user/aop")
    assert not undo.valid_target("", "#c", "h")
    assert not undo.valid_target("n", "chan", "h")           # not a channel
    assert not undo.valid_target("n", "#c,#d", "h")          # list of channels
    assert not undo.valid_target("n", "#c d", "h")
    assert not undo.valid_target("n", "#c", "")
    assert not undo.valid_target("n", "#c", "a b")
    assert not undo.valid_target("n", "#c", "h" * 300)


def _row(**kw):
    base = dict(ts=1.0, network="libera", channel="#c", nick="n", host="h.example",
                plugin="SpamGuard", action="kban", detail="d", outcome="enforced",
                is_action=True, via="native")
    base.update(kw)
    return history.Row(**base)


def _page(row, token="tok"):
    return render.history_page([row], 1, 200, {}, {}, undo_token=token)


def test_undo_button_only_for_real_native_bans_with_a_token():
    assert "/panel/controls/history/undo" in _page(_row())
    assert "Undo" in _page(_row(action="ban"))
    assert "Undo" not in _page(_row(), token="")                     # write disabled
    assert "Undo" not in _page(_row(via="x"))                        # X-routed
    assert "Undo" not in _page(_row(action="quiet"))
    assert "Undo" not in _page(_row(is_action=False, action="would kban", outcome="exempt"))
    assert "Undo" not in _page(_row(host=""))


def test_undo_form_values_are_escaped():
    html = _page(_row(host='"><script>x</script>', channel="#<b>"))
    assert "<script>" not in html and "<b>" not in html
