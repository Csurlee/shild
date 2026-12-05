"""The top menu marks the tab of the current page. Pure: render only."""
import pytest

from plugins.WebPanel import render


@pytest.mark.parametrize("path, href", [
    ("/", "/panel/"), ("", "/panel/"),
    ("/history", "/panel/history"), ("/history/", "/panel/history"),
    ("/devin", "/panel/devin"),
    ("/log/undernet/%23a", "/panel/logs"), ("/logs", "/panel/logs"),
    ("/live/decisions", "/panel/live"),
    ("/controls/terms", "/panel/controls"),
])
def test_marks_exactly_the_current_tab(path, href):
    page = render.mark_active(render.page("t", "h", "<p>b</p>"), path)
    assert page.count(b'aria-current="page"') == 1
    assert f'<a href="{href}" aria-current="page">'.encode() in page


def test_unknown_page_marks_nothing_and_body_links_stay_untouched():
    page = render.page("t", "h", '<a href="/panel/gate">again</a>')
    assert b"aria-current" not in render.mark_active(page, "/nosuch")
    marked = render.mark_active(page, "/gate")
    assert marked.count(b'aria-current="page"') == 1
    assert b'<a href="/panel/gate">again</a>' in marked


def test_highlight_is_in_the_stylesheet_not_inline():
    assert b'.nav a[aria-current="page"]' in render.STYLE_CSS
    assert b"style=" not in render.mark_active(render.page("t", "h", ""), "/gate")


def test_menu_keeps_every_entry_and_never_scrolls():
    page = render.page("t", "h", "").decode()
    menu = page.partition('<nav class="nav">')[2].partition("</nav>")[0]
    names = [line.split(">")[1].split("<")[0] for line in menu.split() if "href=" in line]
    assert names == ["overview", "live", "history", "devin", "report", "stats",
                     "gate", "logs", "audit", "commands", "controls", "settings"]
    css = render.STYLE_CSS.decode()
    rule = css.partition("\n.nav {")[2].partition("}")[0]
    assert "flex-wrap: wrap" in rule and "overflow" not in rule
