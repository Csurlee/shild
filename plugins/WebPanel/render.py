"""Pure HTML rendering for WebPanel. No supybot import.

Deliberately NOT using httpserver.get_template: it `assert`s (crashes
the request) on a missing template file, and its bare %-substitution
raises ValueError on a stray "%" on the left side of a substitution --
and IRC nicks/messages/log lines contain "%" constantly. Plain string
building instead, with html.escape() at every single insertion point of
untrusted content -- log lines, nicks, channel/network names, hostmasks
all count as untrusted, since any IRC user can put arbitrary text in
most of them. Skipping escaping anywhere here is stored XSS reachable
from any user in any logged channel; the Content-Security-Policy set in
http.py (`default-src 'none'`, no script-src at all) is the second layer,
not a replacement for this one.

**Forms (2026-08-24, `controls_*` functions below)**: the first `<form>`
elements this module has ever emitted, for the new scoped write surface
(kill switches, per-channel toggles, SpamGuard terms, Shild ignore list
-- see plugins/WebPanel/controls.py's own docstring for the allowlist
these forms are restricted to). Every form is `method="post"`, carries a
hidden CSRF field (csrf_field below), and every value a form could ever
submit is escaped the same as any other untrusted content -- a form
field is exactly as attacker-reachable as an IRC nick, since anyone who
can view the page can also submit it. No JavaScript, no inline
`style=` attributes (CSS classes only, same `style-src 'self'`
constraint the existing heatmap already follows) -- every visual state
(armed/safe, on/off) is a CSS class in STYLE_CSS, not inline styling.
"""
from __future__ import annotations

import datetime
import html
import urllib.parse
from typing import Iterable, Tuple

from . import gateview
from . import devinview
from . import history

from . import audit_view


def escape(s: str) -> str:
    return html.escape(s, quote=True)


_PAGE = """<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{refresh}<title>{title}</title>
<link rel="stylesheet" href="/panel/style.css">
</head>
<body>
<header class="top"><div class="bar"><span class="brand">shild-py</span>
<nav class="nav">
<a href="/panel/">overview</a>
<a href="/panel/live">live</a>
<a href="/panel/history">history</a>
<a href="/panel/devin">devin</a>
<a href="/panel/report">report</a>
<a href="/panel/stats">stats</a>
<a href="/panel/gate">gate</a>
<a href="/panel/logs">logs</a>
<a href="/panel/audit">audit</a>
<a href="/panel/commands">commands</a>
<a href="/panel/controls">controls</a>
<a href="/panel/settings">settings</a>
</nav><!--logout--></div></header>
<main>
<h1>{heading}</h1>
{body}
</main>
</body>
</html>
"""

# Filled in per request by http.py; every page is built from escaped text,
# so nothing a user wrote can contain this marker.
LOGOUT_MARKER = b"<!--logout-->"


def logout_form(token: str) -> bytes:
    return (
        '<form class="logout" method="post" action="/panel/logout">'
        f'{csrf_field(token)}<button type="submit">Log out</button></form>'
    ).encode("utf-8")


_LOGIN_PAGE = """<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>shild-py: log in</title>
<link rel="stylesheet" href="/panel/style.css">
</head>
<body>
<header class="top"><div class="bar"><span class="brand">shild-py</span></div></header>
<main class="login">
<h1>Log in</h1>
{message}
<form method="post" action="/panel/login">
{csrf}
<label>User name <input type="text" name="username" autocomplete="username" required autofocus></label>
<label>Password <input type="password" name="password" autocomplete="current-password" required></label>
<button type="submit">Log in</button>
</form>
</main>
</body>
</html>
"""


def login_page(token: str, message: str = "") -> bytes:
    return _LOGIN_PAGE.format(
        csrf=csrf_field(token),
        message=flash_banner("error", message) if message else "",
    ).encode("utf-8")


STYLE_CSS = rb"""
:root {
    --bg: #0d1117; --surface: #161b22; --surface-2: #1c232d; --border: #30363d;
    --text: #e6edf3; --muted: #8b949e; --accent: #58a6ff; --accent-bg: #1f6feb;
    --ok: #3fb950; --warn: #d29922; --danger: #f85149; --code: #a5d6ff;
    --radius: 8px;
}
@media (prefers-color-scheme: light) {
    :root {
        --bg: #f6f8fa; --surface: #ffffff; --surface-2: #eef1f4; --border: #d0d7de;
        --text: #1f2328; --muted: #656d76; --accent: #0969da; --accent-bg: #0969da;
        --ok: #1a7f37; --warn: #9a6700; --danger: #cf222e; --code: #0550ae;
    }
}
* { box-sizing: border-box; }
html { color-scheme: dark light; }
body {
    margin: 0; background: var(--bg); color: var(--text);
    font: 15px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.top {
    position: sticky; top: 0; z-index: 5; background: var(--surface);
    border-bottom: 1px solid var(--border);
}
.bar {
    max-width: 1100px; margin: 0 auto; padding: 0.6em 1em;
    display: flex; flex-wrap: wrap; align-items: center; gap: 0.4em 1em;
}
.brand { font-weight: 700; letter-spacing: 0.02em; white-space: nowrap; }
.brand::before { content: "\25C6 "; color: var(--accent); }
/* the menu gets its own row under the brand and Log out, and wraps */
.nav { display: flex; flex-wrap: wrap; flex: 1 0 100%; order: 3; gap: 0.25em; margin: 0; padding: 0; }
.nav a {
    color: var(--muted); padding: 0.3em 0.55em; border-radius: 999px;
    white-space: nowrap; font-size: 0.93em;
}
.nav a:hover { background: var(--surface-2); color: var(--text); text-decoration: none; }
main { max-width: 1100px; margin: 0 auto; padding: 1.2em 1em 3em; }
h1 { font-size: 1.6em; margin: 0.2em 0 0.8em; }
h2 {
    font-size: 0.8em; text-transform: uppercase; letter-spacing: 0.08em;
    color: var(--muted); margin: 2em 0 0.6em; font-weight: 600;
}
p { margin: 0.6em 0; }
table {
    border-collapse: separate; border-spacing: 0; width: 100%;
    background: var(--surface); border: 1px solid var(--border);
    border-radius: var(--radius); overflow: hidden; font-size: 0.95em;
}
td, th { padding: 0.55em 0.9em; text-align: left; border-bottom: 1px solid var(--border); }
tr:last-child > td, tr:last-child > th { border-bottom: 0; }
tbody tr:hover > td, tbody tr:hover > th, table tr:hover > td { background: var(--surface-2); }
th { color: var(--muted); font-weight: 500; }
table > tbody > tr > th:first-child { width: 38%; }
pre {
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
    padding: 1em; overflow-x: auto; white-space: pre-wrap; word-break: break-word;
    font: 13px/1.5 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
code {
    color: var(--code); background: var(--surface-2); padding: 0.1em 0.4em;
    border-radius: 4px; font: 0.9em ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
ul { list-style: none; margin: 0.6em 0; padding: 0; background: var(--surface);
     border: 1px solid var(--border); border-radius: var(--radius); }
li { padding: 0.5em 0.9em; border-bottom: 1px solid var(--border); }
li:last-child { border-bottom: 0; }
button {
    font: inherit; font-size: 0.9em; cursor: pointer; color: var(--text);
    background: var(--surface-2); border: 1px solid var(--border);
    border-radius: 6px; padding: 0.3em 0.9em;
}
button:hover { border-color: var(--accent); color: var(--accent); }
input[type=text], input[type=password], input[type=number], select {
    font: inherit; color: var(--text); background: var(--bg);
    border: 1px solid var(--border); border-radius: 6px; padding: 0.35em 0.6em;
}
input[type=text]:focus, select:focus { outline: 2px solid var(--accent); border-color: transparent; }
input[type=checkbox] { accent-color: var(--accent); }
form { margin: 0.6em 0; }
form.inline-form { display: inline-block; margin: 0.2em 0 0.2em 0.6em; }
li form.inline-form { float: right; margin: 0; }
td form.inline-form { white-space: nowrap; margin: 0; }
.cmd-help { color: var(--muted); }
.parted { color: var(--warn); }
.flash-ok, .flash-err {
    padding: 0.6em 0.9em; border-radius: var(--radius); border: 1px solid var(--border);
    border-left-width: 4px; background: var(--surface);
}
.flash-ok { border-left-color: var(--ok); color: var(--ok); }
.flash-err { border-left-color: var(--danger); color: var(--danger); }
.switch-armed, .switch-safe { font-weight: 600; white-space: nowrap; }
.switch-armed { color: var(--danger); }
.switch-safe { color: var(--ok); }
.switch-armed::before, .switch-safe::before { content: "\25CF "; }
.toggle-row form { display: inline; }
.toggle-row .state-on { color: var(--ok); font-weight: 600; }
.toggle-row .state-off { color: var(--muted); }
.controls-section { margin-bottom: 2em; }
.dangerous-confirm { color: var(--warn); font-size: 0.9em; }
tr.history-would > td { color: var(--muted); }
.history-filters { display: flex; flex-wrap: wrap; gap: 0.6em; align-items: center; margin: 0.8em 0; }
.history-filters label { color: var(--muted); font-size: 0.9em; }
.history-filters input[type=number] { width: 6em; }
table.history-table td, table.history-table th { padding: 0.45em 0.4em; }
table.history-table > tbody > tr > th:first-child { width: 1%; }
td form.allow-form { white-space: normal; min-width: 8em; }
.allow-form button { margin: 0.1em 0; padding: 0.15em 0.5em; font-size: 0.85em; }
table.heatmap { width: auto; table-layout: fixed; background: none; border: 0; }
table.heatmap th, table.heatmap td {
    padding: 0.15em 0.4em; text-align: center; border: 1px solid var(--bg);
    font-size: 0.85em; min-width: 1.6em;
}
table.heatmap th:first-child, table.heatmap td:first-child { text-align: right; }
td.heat-0 { background: var(--surface); color: var(--muted); }
td.heat-1 { background: #1b3a2f; color: #ddd; }
td.heat-2 { background: #2e6b4a; color: #eee; }
td.heat-3 { background: #4fa860; color: #111; }
td.heat-4 { background: #9ee06a; color: #111; }
/* ---- colour layer: palette, gradients and per-section hues ---- */
:root {
    --c1: #a371f7; --c2: #58a6ff; --c3: #39c5cf; --c4: #3fb950;
    --c5: #e3b341; --c6: #f0883e; --c7: #f778ba;
    --rainbow: linear-gradient(90deg, var(--c1), var(--c2), var(--c3), var(--c4), var(--c5), var(--c6), var(--c7));
}
@media (prefers-color-scheme: light) {
    :root {
        --c1: #8250df; --c2: #0969da; --c3: #1b7c83; --c4: #1a7f37;
        --c5: #9a6700; --c6: #bc4c00; --c7: #bf3989;
    }
}
body {
    background:
        radial-gradient(900px 420px at 88% -120px, color-mix(in srgb, var(--c1) 24%, transparent), transparent),
        radial-gradient(800px 380px at 5% -100px, color-mix(in srgb, var(--c2) 22%, transparent), transparent),
        radial-gradient(700px 360px at 50% 110%, color-mix(in srgb, var(--c7) 12%, transparent), transparent),
        var(--bg);
    background-attachment: fixed;
}
a { color: var(--c2); }
a:hover { color: var(--c3); }
.top {
    border-bottom: 3px solid; border-image: var(--rainbow) 1;
    background: color-mix(in srgb, var(--surface) 88%, transparent);
    backdrop-filter: blur(8px);
}
.brand, h1 {
    background: linear-gradient(90deg, var(--c1), var(--c2), var(--c3));
    -webkit-background-clip: text; background-clip: text; color: transparent;
}
h1 { display: inline-block; }
.brand::before { -webkit-text-fill-color: var(--c7); }
.nav a::before {
    content: ""; display: inline-block; width: 0.5em; height: 0.5em; border-radius: 50%;
    margin-right: 0.45em; background: var(--hue, var(--c2));
}
.nav a:nth-child(7n+1) { --hue: var(--c1); }
.nav a:nth-child(7n+2) { --hue: var(--c2); }
.nav a:nth-child(7n+3) { --hue: var(--c3); }
.nav a:nth-child(7n+4) { --hue: var(--c4); }
.nav a:nth-child(7n+5) { --hue: var(--c5); }
.nav a:nth-child(7n+6) { --hue: var(--c6); }
.nav a:nth-child(7n+7) { --hue: var(--c7); }
.nav a:hover {
    color: var(--text); background: color-mix(in srgb, var(--hue) 18%, transparent);
}
.nav a[aria-current="page"] {
    color: var(--text); font-weight: 700;
    background: color-mix(in srgb, var(--hue) 34%, transparent);
    box-shadow: inset 0 0 0 1px var(--hue);
}
h2:nth-of-type(7n+1),
h2:nth-of-type(7n+1) + table, h2:nth-of-type(7n+1) + ul { --h: var(--c1); }
h2:nth-of-type(7n+2),
h2:nth-of-type(7n+2) + table, h2:nth-of-type(7n+2) + ul { --h: var(--c2); }
h2:nth-of-type(7n+3),
h2:nth-of-type(7n+3) + table, h2:nth-of-type(7n+3) + ul { --h: var(--c3); }
h2:nth-of-type(7n+4),
h2:nth-of-type(7n+4) + table, h2:nth-of-type(7n+4) + ul { --h: var(--c4); }
h2:nth-of-type(7n+5),
h2:nth-of-type(7n+5) + table, h2:nth-of-type(7n+5) + ul { --h: var(--c5); }
h2:nth-of-type(7n+6),
h2:nth-of-type(7n+6) + table, h2:nth-of-type(7n+6) + ul { --h: var(--c6); }
h2:nth-of-type(7n+7),
h2:nth-of-type(7n+7) + table, h2:nth-of-type(7n+7) + ul { --h: var(--c7); }
h2 { color: var(--h, var(--muted)); }
h2::before {
    content: ""; display: inline-block; width: 1em; height: 0.28em; border-radius: 3px;
    margin-right: 0.6em; vertical-align: middle; background: var(--h, var(--c2));
}
h2 + table, h2 + ul { border-top: 3px solid var(--h, var(--c2)); }
tbody tr:hover > td, tbody tr:hover > th, table tr:hover > td {
    background: color-mix(in srgb, var(--h, var(--c2)) 13%, var(--surface));
}
li:hover { background: color-mix(in srgb, var(--h, var(--c2)) 10%, var(--surface)); }
code {
    color: var(--c3); background: color-mix(in srgb, var(--c3) 14%, var(--surface));
}
button {
    color: #fff; border: 0; font-weight: 600;
    background: linear-gradient(135deg, var(--c1), var(--c2));
}
button:hover { color: #fff; filter: brightness(1.15); border: 0; }
li button {
    color: var(--danger); background: transparent; border: 1px solid var(--danger);
}
li button:hover {
    color: #fff; background: var(--danger); border: 1px solid var(--danger); filter: none;
}
td.switch-armed { background: color-mix(in srgb, var(--danger) 14%, var(--surface)); }
td.switch-safe { background: color-mix(in srgb, var(--ok) 14%, var(--surface)); }
.flash-ok { background: color-mix(in srgb, var(--ok) 14%, var(--surface)); }
.flash-err { background: color-mix(in srgb, var(--danger) 14%, var(--surface)); }
input[type=text]:focus, select:focus { outline-color: var(--c1); }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 0.8em; margin: 0.6em 0; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 0.8em 1em; border-top: 3px solid var(--c2); }
.card h3 { margin: 0 0 0.4em; font-size: 1em; }
.card p { margin: 0.2em 0; color: var(--muted); font-size: 0.9em; }
.card.bad { border-top-color: var(--danger); }
.card.warn { border-top-color: var(--warn); }
.card.ok { border-top-color: var(--ok); }
.alerts { list-style: none; margin: 0.6em 0; padding: 0; background: none; border: 0; }
.alerts li { border: 1px solid var(--border); border-left-width: 4px; border-radius: var(--radius); background: var(--surface); margin-bottom: 0.4em; padding: 0.5em 0.9em; }
.alerts li.bad { border-left-color: var(--danger); }
.alerts li.warn { border-left-color: var(--warn); }
.alerts li.info { border-left-color: var(--c2); }
.alerts li.ok { border-left-color: var(--ok); }
.settings-confirm { display: block; margin: 0.4em 0; }
meter { width: 100%; min-width: 6em; height: 0.9em; }
table.settings { overflow: visible; }
.helpmark {
    position: relative; display: inline-block; width: 1.35em; height: 1.35em; line-height: 1.3em;
    margin-left: 0.4em; text-align: center; border-radius: 50%; border: 1px solid var(--c2);
    color: var(--c2); font-size: 0.8em; font-style: italic; font-weight: 700; cursor: help;
}
.helpmark .tip {
    visibility: hidden; position: absolute; left: 0; top: 1.7em; z-index: 20;
    width: 30em; max-width: 70vw; padding: 0.7em 0.9em; text-align: left; white-space: normal;
    font-size: 1.1em; font-style: normal; font-weight: 400; line-height: 1.45; color: var(--text);
    background: var(--surface-2); border: 1px solid var(--c2); border-radius: var(--radius);
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.45);
}
.helpmark:hover .tip, .helpmark:focus .tip { visibility: visible; }
@media (max-width: 700px) {
    .helpmark .tip { position: fixed; left: 1em; right: 1em; top: auto; bottom: 1em; width: auto; max-width: none; }
}
@media (max-width: 700px) {
    .top { position: static; }
    main { padding: 1em 0.75em 2em; }
    table { display: block; overflow-x: auto; }
    table > tbody > tr > th:first-child { width: auto; }
    li form.inline-form { float: none; display: block; margin-top: 0.4em; }
}

/* login page and the header's Log out button */
form.logout { margin: 0 0 0 auto; }
form.logout button { white-space: nowrap; }
main.login { max-width: 24em; }
main.login form { display: flex; flex-direction: column; gap: 0.9em; }
main.login label { display: flex; flex-direction: column; gap: 0.3em; color: var(--muted); }
main.login input:focus { outline: 2px solid var(--accent); border-color: transparent; }
"""


def page(title: str, heading: str, body_html: str, refresh_secs: int | None = None) -> bytes:
    """`body_html` is trusted to already be escaped -- every caller in
    this module builds it via escape() below, and http.py never passes
    raw request data straight into this function. `refresh_secs`, when
    given, adds a <meta http-equiv="refresh"> tag -- this is how the
    live-preview pages poll without any JavaScript at all, which matters
    because the CSP set in http.py is `default-src 'none'` with no
    script-src: no JS can run on this site, period, so an escaping
    mistake anywhere degrades to garbled text instead of executing."""
    refresh = (
        f'<meta http-equiv="refresh" content="{int(refresh_secs)}">'
        if refresh_secs else ""
    )
    return _PAGE.format(
        title=escape(title), heading=escape(heading), body=body_html, refresh=refresh,
    ).encode("utf-8")


def mark_active(body: bytes, path: str) -> bytes:
    """Marks the top menu's link for `path` (relative to /panel). Only the
    first match is changed, and the menu comes before the page body."""
    section = path.partition("?")[0].strip("/").split("/", 1)[0]
    if section == "log":
        section = "logs"
    link = f'<a href="/panel/{section}">'.encode("utf-8")
    head, found, rest = body.partition(b"</nav>")
    if not found:
        return body
    return head.replace(link, link[:-1] + b' aria-current="page">', 1) + found + rest


def simple_message(message: str) -> str:
    return f"<p>{escape(message)}</p>"


def _parted_annotation(parted_since: float | None, retention_days: int) -> str:
    """Empty string for a channel that's still joined (parted_since is
    None) -- ONLY a parted channel gets the "(Parted -- deletes <date>)"
    marker, per the explicit "only on part" requirement. The date shown
    is when retention cleanup deletes the log directory (parted_since +
    retention_days), not the part date itself, so it doubles as an
    early warning rather than just a status label."""
    if parted_since is None:
        return ""
    deletion = datetime.datetime.fromtimestamp(
        parted_since + retention_days * 86400
    ).strftime("%Y-%m-%d")
    return f' <span class="parted">(Parted -- deletes {escape(deletion)})</span>'


def logs_index(
    entries: Iterable[Tuple[str, str, int, float, "float | None"]],
    retention_days: int,
) -> str:
    """entries: iterable of (network, channel, size_bytes, mtime_epoch,
    parted_since_epoch_or_None), already sorted by the caller.
    parted_since is None for a channel the bot is still joined to;
    otherwise the epoch time it was FIRST observed parted (see
    plugins/WebPanel/parted.py) -- see _parted_annotation above for how
    that's rendered."""
    rows = []
    for network, channel, size, mtime, parted_since in entries:
        url = "/panel/log/%s/%s" % (
            urllib.parse.quote(network, safe=""),
            urllib.parse.quote(channel, safe=""),
        )
        when = datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M")
        channel_cell = escape(channel) + _parted_annotation(parted_since, retention_days)
        rows.append(
            "<tr><td><a href=\"%s\">%s</a></td><td>%s</td>"
            "<td>%s bytes</td><td>%s</td></tr>" % (
                escape(url), escape(network), channel_cell,
                # NOT the bare builtin format(size, ",") -- merely
                # importing supybot monkeypatches the real `format`
                # builtin process-wide (supybot/__init__.py:38, replaces
                # it with supybot's own i18n-string function, a totally
                # different signature) -- an f-string's :, spec doesn't
                # go through that call at all, so it's the only safe way
                # to comma-format an int anywhere in this codebase once
                # supybot has been imported (which it always has been,
                # by the time this module is reachable).
                f"{size:,}", escape(when),
            )
        )
    if not rows:
        return "<p>No channel logs yet.</p>"
    return (
        "<table><tr><th>network</th><th>channel</th><th>size</th>"
        "<th>last write</th></tr>" + "".join(rows) + "</table>"
    )


def log_tail(network: str, channel: str, lines: Iterable[str], requested_n: int) -> str:
    body_lines = "\n".join(escape(line) for line in lines)
    return (
        "<p>Last %d line(s) of %s / %s. <a href=\"/panel/logs\">back to index</a></p>"
        "<pre>%s</pre>" % (requested_n, escape(network), escape(channel), body_lines)
    )


def plain_text_block(label: str, text: str) -> str:
    return "<p>%s</p><pre>%s</pre>" % (escape(label), escape(text))


def dashboard_section(snapshot, alert_list, protection_rows, recent_rows, now: float,
                      board: "str" = "") -> str:
    """The dashboard at the top of the home page. alert_list: dashboard.alerts();
    protection_rows: (label, state_text, css_class) triples for the kill switches
    and observe-only lists; recent_rows: history.Row objects, newest first."""
    parts = ["<h2>Needs attention</h2>"]
    if alert_list:
        parts.append('<ul class="alerts">' + "".join(
            f'<li class="{escape(level)}">{escape(text)}</li>' for level, text in alert_list) + "</ul>")
    else:
        parts.append('<ul class="alerts"><li class="ok">All clear.</li></ul>')

    parts.append("<h2>Networks</h2>")
    nets = (snapshot or {}).get("networks", [])
    if not nets:
        parts.append("<p>No network status yet.</p>")
    else:
        cards = []
        for net in nets:
            channels = net.get("channels", [])
            opped = sum(1 for c in channels if c.get("opped"))
            nick, wanted = net.get("nick", ""), net.get("wanted", "")
            if not net.get("connected"):
                tone, state = "bad", "not connected"
            elif wanted and nick.lower() != wanted.lower():
                tone, state = "warn", f"on nick {nick}, wanted {wanted}"
            else:
                tone, state = "ok", f"connected as {nick}"
            cards.append(
                f'<div class="card {tone}"><h3>{escape(str(net.get("network", "?")))}</h3>'
                f"<p>{escape(state)}</p><p>{len(channels)} channels, opped in {opped}</p></div>")
        parts.append('<div class="cards">' + "".join(cards) + "</div>")

    parts.append("<h2>Protection</h2>")
    rows = "".join(
        f'<tr><td>{escape(label)}</td><td class="{escape(css)}">{escape(text)}</td></tr>'
        for label, text, css in protection_rows)
    parts.append(f"<table>{rows}</table>" if rows else "<p>No protection plugins loaded.</p>")

    parts.append("<h2>Recent actions</h2>")
    if not recent_rows:
        parts.append('<p>No kicks or bans in the logs yet. <a href="/panel/history">history</a></p>')
    else:
        body = "".join(
            "<tr><td>%s</td><td>%s / %s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                escape(datetime.datetime.fromtimestamp(r.ts).strftime("%m-%d %H:%M")),
                escape(r.network), escape(r.channel), escape(r.nick), escape(r.plugin),
                escape(r.action))
            for r in recent_rows)
        parts.append("<table><tr><th>time</th><th>channel</th><th>nick</th><th>plugin</th>"
                     f'<th>action</th></tr>{body}</table><p><a href="/panel/history">all history</a></p>')
    parts.append(board)
    parts.append("<h2>Shild details</h2>")
    return "".join(parts)


def scoreboard_section(board: dict) -> str:
    """The ban accuracy scoreboard (scoreboard.build()), Shild bans only."""
    total = board["total"]
    parts = ["<h2>Ban accuracy (Shild)</h2>"]
    if not total.bans:
        return parts[0] + "<p>No Shild bans in the log yet.</p>"
    score = ("no reviews yet" if total.accuracy is None else
             f"{total.accuracy:.0%} right of {total.right + total.wrong} reviewed")
    parts.append(f'<p>Accuracy: {escape(score)}. '
                 '<a href="/panel/history?plugin=Shild">Review Shild bans</a></p>')
    for title, rows in (("all time", [("total", total)]), ("rule", board["rules"]),
                        ("channel", board["channels"]), ("month", board["months"])):
        body = "".join(
            f"<tr><td>{escape(str(name))}</td><td>{t.bans}</td><td>{t.right}</td>"
            f"<td>{t.wrong}</td><td>{t.unreviewed}</td></tr>" for name, t in rows)
        parts.append(f"<table><tr><th>{title}</th><th>bans</th><th>right</th><th>wrong</th>"
                     f"<th>unreviewed</th></tr>{body}</table>")
    return "".join(parts)


def overview(snapshot: dict) -> str:
    """snapshot: a plugins/Shild `Shild.runtime_snapshot()` dict -- see
    that method's docstring. Formats the SAME data !shildstatus does, so
    the two can never drift out of sync with each other."""
    stats = snapshot["stats"]
    if snapshot["ollama_enabled"]:
        if snapshot["ollama_latency_p50_ms"] is not None:
            ollama_line = (
                f"p50={snapshot['ollama_latency_p50_ms']:.0f}ms "
                f"p99={snapshot['ollama_latency_p99_ms']:.0f}ms"
            )
        else:
            ollama_line = "enabled, no samples yet"
    else:
        ollama_line = "disabled (classifier-only)"

    rows = [
        ("uptime", f"{snapshot['uptime_secs']}s"),
        ("classifier", "loaded" if snapshot["classifier_available"] else "unavailable"),
        ("classifier schema", snapshot["classifier_schema_hash"] or "n/a"),
        ("worker", "running" if snapshot["worker_running"] else "STOPPED"),
        ("worker dropped", str(snapshot["worker_dropped_count"])),
        ("ollama", ollama_line),
        ("joins (since restart)", str(stats.get("joins", 0))),
        ("messages (since restart)", str(stats.get("messages", 0))),
        ("decisions (since restart)", str(stats.get("decisions", 0))),
        ("degraded (since restart)", str(stats.get("degraded", 0))),
        ("gated (since restart)", str(stats.get("gated", 0))),
        ("enforced (since restart)", str(stats.get("enforced", 0))),
        ("evidence cache", f"{snapshot['evidence_cache_size']} entries"),
        ("budget", str(snapshot["budget_stats"])),
        ("kill switch", "ON (safe)" if snapshot["kill_switch"] else "OFF (live)"),
        ("pending unbans", str(snapshot["pending_unbans"])),
        ("ignored hosts", str(snapshot.get("ignore_list_size", 0))),
    ]
    body_rows = "".join(
        f"<tr><th>{escape(k)}</th><td>{escape(v)}</td></tr>" for k, v in rows
    )
    return (
        f"<table>{body_rows}</table>"
        "<p>The \"(since restart)\" counters above reset to 0 on every bot "
        "restart or `@reload Shild` -- see <a href=\"/panel/stats\">stats</a> "
        "for real historical activity that doesn't reset.</p>"
        "<p><a href=\"/panel/scans\">recent scanned hosts</a> | "
        "<a href=\"/panel/logs\">channel logs</a> | "
        "<a href=\"/panel/report\">daily report</a></p>"
    )


def observe_only_table(lists: Iterable[Tuple[str, "Iterable[str] | None"]]) -> str:
    """lists: (plugin name, its protection.observeOnlyChannels entries, or
    None if that plugin isn't loaded). Read-only."""
    rows = []
    for name, channels in lists:
        if channels is None:
            value = "plugin not running"
        else:
            value = " ".join(sorted(channels)) or "(none)"
        rows.append(f"<tr><th>{escape(name)}</th><td>{escape(value)}</td></tr>")
    return (
        "<h2>Observe-only channels</h2>"
        "<p>Logged and relayed there, never acted on.</p>"
        f"<table>{''.join(rows)}</table>"
    )


def channel_stats_table(rows: Iterable[Tuple[str, str, object]]) -> str:
    """rows: iterable of (network, channel, ChannelStat-like object with
    .msgs/.joins/.parts/.kicks/.quits/.users attributes) -- see
    plugins/ChannelStats/plugin.py's ChannelStat. Object rather than a
    typed import so render.py stays supybot-free."""
    rows = sorted(rows, key=lambda r: (r[0], r[1]))
    if not rows:
        return "<p>No channel stats recorded yet.</p>"
    body_rows = []
    for network, channel, stat in rows:
        body_rows.append(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
            "<td>%s</td><td>%s</td></tr>" % (
                escape(network), escape(channel),
                getattr(stat, "msgs", 0), getattr(stat, "joins", 0),
                getattr(stat, "parts", 0), getattr(stat, "kicks", 0),
                getattr(stat, "quits", 0),
            )
        )
    return (
        "<table><tr><th>network</th><th>channel</th><th>messages</th>"
        "<th>joins</th><th>parts</th><th>kicks</th><th>quits</th></tr>"
        + "".join(body_rows) + "</table>"
    )


_HEATMAP_WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


def _heat_level(count: int, max_count: int) -> int:
    """0-4 quantized bucket for a CSS class -- WebPanel's CSP is
    `style-src 'self'` with no `unsafe-inline`, so per-cell color has to
    come from a class in STYLE_CSS, not an inline style= attribute."""
    if count <= 0 or max_count <= 0:
        return 0
    ratio = count / max_count
    if ratio >= 0.75:
        return 4
    if ratio >= 0.5:
        return 3
    if ratio >= 0.25:
        return 2
    return 1


def activity_heatmap(grid: list | None) -> str:
    """grid: 7x24 row-major (Monday=0..Sunday=6, hour 0-23) event counts
    -- see scripts/daily_data_summary.py's summarize_rows for how it's
    built. Mostly join timing today, since messageAnalysis defaults off."""
    if not grid or not any(any(row) for row in grid):
        return (
            "<h2>Activity heatmap</h2>"
            "<p>No timestamped events in the current window yet.</p>"
        )
    flat_max = max((v for row in grid for v in row), default=0)
    header = "<tr><th></th>" + "".join(
        f"<th>{h:02d}</th>" for h in range(24)) + "</tr>"
    body_rows = []
    for day_idx, day_name in enumerate(_HEATMAP_WEEKDAYS):
        row = grid[day_idx] if day_idx < len(grid) else [0] * 24
        cells = []
        for hour in range(24):
            count = row[hour] if hour < len(row) else 0
            level = _heat_level(count, flat_max)
            tooltip = escape(f"{day_name} {hour:02d}:00 -- {count} event(s)")
            cells.append(
                f'<td class="heat-{level}" title="{tooltip}">'
                f'{count or ""}</td>'
            )
        body_rows.append(f"<tr><th>{escape(day_name)}</th>{''.join(cells)}</tr>")
    return (
        "<h2>Activity heatmap (events by hour, server-local time)</h2>"
        '<table class="heatmap">' + header + "".join(body_rows) + "</table>"
    )


def aggregate_block(title: str, result: dict | None, computed_at: float,
                     error: str | None) -> str:
    """Generic renderer for a plugins/WebPanel/stats.SummaryCache result
    -- used by both /panel/stats (near-miss/distribution summary) and
    /panel/gate (pre/post-gate A/B). `result` is shown as an indented,
    escaped JSON dump rather than bespoke tables for every possible key
    -- both underlying computations (scripts.daily_data_summary,
    scripts.gate_report) already produce a stable, documented dict shape
    meant to be read directly; a hand-built table per field would just
    be a second, driftable copy of that shape."""
    import json as _json

    parts = [f"<h2>{escape(title)}</h2>"]
    if result is None:
        parts.append("<p>Not computed yet -- check back in a few seconds.</p>")
    else:
        when = (
            datetime.datetime.fromtimestamp(computed_at).strftime("%Y-%m-%d %H:%M:%S")
            if computed_at else "?"
        )
        parts.append(f"<p>Computed at {escape(when)}.</p>")
        parts.append(f"<pre>{escape(_json.dumps(result, indent=2, default=str))}</pre>")
    if error:
        parts.append(f"<p class=\"error\">Last refresh attempt failed: {escape(error)}</p>")
    return "".join(parts)


def _count_table(title: str, counts: dict, label_of, total: int) -> str:
    if not counts:
        return ""
    top = max(counts.values())
    rows = "".join(
        f"<tr><td>{escape(label_of(k))}</td>"
        f'<td><meter min="0" max="{int(top)}" value="{int(v)}"></meter></td>'
        f"<td>{int(v)}</td><td>{(v / total if total else 0):.0%}</td></tr>"
        for k, v in sorted(counts.items(), key=lambda kv: -kv[1]))
    return f"<h2>{escape(title)}</h2><table>{rows}</table>"


def gate_page(result, computed_at: float, error, changes, token: str, can_write: bool) -> str:
    """The evidence-gate report in plain words. result: scripts.gate_report
    .analyze dict (None until the background pass has run); changes:
    gateview.Change rows, newest first."""
    parts = [
        "<p>Shild first guesses a verdict for each join or message, then checks "
        "hard evidence. This page shows how often that check changed the guess.</p>"]
    if error:
        parts.append(f'<p class="flash-err">Last refresh failed: {escape(error)}</p>')
    if result is None:
        parts.append("<p>Counting the decision log; reload in a few seconds.</p>")
    else:
        covered = result.get("covered_rows", 0)
        cards = (
            ("Decisions checked", f"{covered:,}", ""),
            ("Changed by evidence", f"{result.get('gated', 0):,}",
             f"{result.get('gate_rate', 0):.1%} of checked"),
            ("Softened", f"{result.get('downgrades', 0):,}", "fewer false bans"),
            ("Made stricter", f"{result.get('escalations', 0):,}", "caught what was missed"),
        )
        parts.append('<div class="cards">' + "".join(
            f'<div class="card"><h3>{escape(v)}</h3><p>{escape(t)}</p><p>{escape(sub)}</p></div>'
            for t, v, sub in cards) + "</div>")
        gated = result.get("gated", 0)
        parts.append(_count_table("Why verdicts changed", result.get("rule_counts", {}),
                                  gateview.rule_text, gated))
        pairs = result.get("downgrade_pairs", {})
        parts.append(_count_table("Before and after", pairs,
                                  lambda k: k.replace("->", " to "), gated))
        parts.append(_count_table("Evidence involved", result.get("evidence_signal_counts", {}),
                                  gateview.signal_text, gated))
        when = (datetime.datetime.fromtimestamp(computed_at).strftime("%Y-%m-%d %H:%M")
                if computed_at else "?")
        old = result.get("pre_phase_1_5_rows", 0)
        parts.append(f'<p class="cmd-help">Counted at {escape(when)}. '
                     f"{old:,} older rows without gate data are left out.</p>")
    parts.append("<h2>Latest changed decisions</h2>")
    if not changes:
        parts.append("<p>None in the newest part of the log.</p>")
        return "".join(parts)
    rows = []
    for c in changes:
        button = ""
        if can_write and c.host:
            button = (
                '<form class="inline-form" method="post" action="/panel/controls/ignore">'
                '<input type="hidden" name="action" value="add">'
                '<input type="hidden" name="target" value="shild">'
                f'<input type="hidden" name="host" value="{escape(c.host)}">'
                f'{csrf_field(token)}<button type="submit">Ignore host</button></form>')
        when = datetime.datetime.fromtimestamp(c.ts).strftime("%m-%d %H:%M")
        rows.append(
            f"<tr><td>{escape(when)}</td><td>{escape(c.network)} / {escape(c.channel)}</td>"
            f"<td>{escape(c.nick)}<br><code>{escape(c.host)}</code></td>"
            f"<td>{escape(c.before)} to <strong>{escape(c.after)}</strong></td>"
            f'<td>{escape(gateview.rule_text(c.rule))}<br><span class="cmd-help">'
            f"{escape(c.reason)}</span></td><td>{button}</td></tr>")
    parts.append(
        "<table><tr><th>time</th><th>channel</th><th>who</th><th>verdict</th>"
        "<th>why</th><th></th></tr>" + "".join(rows) + "</table>")
    if can_write:
        parts.append('<p class="cmd-help">"Ignore host" adds it to Shild\'s ignore list, so '
                     "Shild stops judging that host.</p>")
    return "".join(parts)


_ACTION_TEXT = {"allow": "Allowed", "warn": "Warned", "ban": "Judged a ban"}
_EVENT_TEXT = {"join": "Joins", "message": "Messages"}


def _text_of(mapping: dict):
    return lambda key: mapping.get(key, "unknown" if key in (None, "", "None", "null") else str(key))


def stats_summary(result, computed_at: float, error, title: str = "Recent decisions",
                  note: "str | None" = None) -> str:
    """The recent-activity summary (scripts.daily_data_summary.summarize_rows,
    without its heatmap) in plain words. None until the first background pass."""
    parts = [f"<h2>{escape(title)}</h2>"]
    if error:
        parts.append(f'<p class="flash-err">Last refresh failed: {escape(error)}</p>')
    if result is None:
        parts.append("<p>Not computed yet -- check back in a few seconds.</p>")
        return "".join(parts)
    total = result.get("total_rows", 0)
    actions = result.get("fused_action", {})
    cards = [("Decisions", total)] + [(_ACTION_TEXT[a], actions.get(a, 0)) for a in _ACTION_TEXT]
    parts.append('<div class="cards">' + "".join(
        f'<div class="card"><h3>{int(v):,}</h3><p>{escape(t)}</p>'
        f"<p>{(v / total if total else 0):.1%}</p></div>" for t, v in cards) + "</div>")

    def busiest(counts: dict, n: int = 12) -> dict:
        return dict(sorted(counts.items(), key=lambda kv: -kv[1])[:n])

    parts.append(_count_table("Busiest channels", busiest(result.get("network_channel", {})),
                              str, total))
    parts.append(_count_table("Kind of event", result.get("event_type", {}),
                              _text_of(_EVENT_TEXT), total))
    parts.append(_count_table("What decided", busiest(result.get("fused_source", {})),
                              _text_of({}), total))
    parts.append(_count_table("When the AI helper was unavailable",
                              busiest(result.get("degraded_reason", {})), _text_of({}), total))

    near = result.get("top_near_miss_ban", [])[:10]
    if near:
        rows = []
        for e in near:
            ts = e.get("ts")
            when = (datetime.datetime.fromtimestamp(ts).strftime("%m-%d %H:%M")
                    if isinstance(ts, (int, float)) else "?")
            rows.append(
                "<tr><td>%s</td><td>%s / %s</td><td>%s<br><code>%s</code></td>"
                "<td><strong>%s</strong></td><td>%s</td></tr>" % (
                    escape(when), escape(str(e.get("network"))), escape(str(e.get("channel"))),
                    escape(str(e.get("nick"))), escape(str(e.get("host"))),
                    escape(f"{float(e.get('p_ban') or 0):.0%}"),
                    escape(str(e.get("fused_action")))))
        parts.append("<h2>Closest to a ban</h2><table><tr><th>time</th><th>channel</th>"
                     "<th>who</th><th>ban chance</th><th>verdict</th></tr>"
                     + "".join(rows) + "</table>")
    repeats = result.get("repeat_hosts", [])
    if repeats:
        parts.append("<h2>Hosts seen again and again</h2><table><tr><th>network:host</th>"
                     "<th>times</th></tr>" + "".join(
                         f"<tr><td><code>{escape(str(r.get('network_host')))}</code></td>"
                         f"<td>{int(r.get('count', 0))}</td></tr>" for r in repeats) + "</table>")
    when = (datetime.datetime.fromtimestamp(computed_at).strftime("%Y-%m-%d %H:%M")
            if computed_at else "?")
    if note is None:
        note = (f"Counted at {when} from the newest part of the decision log, so it is "
                "recent activity, not an exact time window.")
    parts.append(f'<p class="cmd-help">{escape(note)}</p>')
    return "".join(parts)


def report_text(text: str) -> str:
    """The daily report's small markdown subset (headings, bullet lines,
    paragraphs) as HTML. Every character is escaped; anything else stays
    plain text. "FLAG:" bullets are highlighted."""
    parts: list = []
    items: list = []

    def flush() -> None:
        if items:
            parts.append('<ul class="alerts">' + "".join(items) + "</ul>")
            items.clear()

    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("- "):
            body = stripped[2:]
            tone = "warn" if body.startswith("FLAG:") else "info"
            if tone == "warn":
                body = body[5:].strip()
            items.append(f'<li class="{tone}">{escape(body)}</li>')
            continue
        flush()
        if not stripped:
            continue
        if stripped.startswith("#"):
            parts.append(f"<h2>{escape(stripped.lstrip('#').strip())}</h2>")
        else:
            parts.append(f"<p>{escape(stripped)}</p>")
    flush()
    return "".join(parts)


def report_dates(dates: Iterable[str], current: str) -> str:
    """Links to the other days' reports, newest first."""
    links = [
        f"<strong>{escape(d)}</strong>" if d == current
        else f'<a href="/panel/report?date={escape(d)}">{escape(d)}</a>'
        for d in dates]
    return "<p>" + " | ".join(links) + "</p>" if links else ""


def live_index(
    pairs: Iterable[Tuple[str, str, "float | None"]],
    retention_days: int,
) -> str:
    """pairs: iterable of (network, channel, parted_since_epoch_or_None)
    -- see logs_index's identical parted_since convention above."""
    pairs = sorted(pairs, key=lambda p: (p[0], p[1]))
    if not pairs:
        return "<p>No channels with a log file yet.</p>"
    items = "".join(
        "<li><a href=\"/panel/live/%s/%s\">%s / %s</a>%s</li>" % (
            urllib.parse.quote(network, safe=""), urllib.parse.quote(channel, safe=""),
            escape(network), escape(channel),
            _parted_annotation(parted_since, retention_days),
        )
        for network, channel, parted_since in pairs
    )
    return (
        f"<ul>{items}"
        "<li><a href=\"/panel/live/decisions\">Shild decision feed (all networks)</a></li>"
        "</ul>"
    )


def live_channel(network: str, channel: str, lines: Iterable[str], refresh_secs: int) -> str:
    body_lines = "\n".join(escape(line) for line in lines)
    return (
        "<p>%s / %s -- auto-refreshing every %ds. "
        "<a href=\"/panel/live\">back to live index</a></p>"
        "<pre>%s</pre>" % (escape(network), escape(channel), refresh_secs, body_lines)
    )


def live_disabled(network: str, channel: str) -> str:
    return simple_message(
        f"Live preview is disabled (livePreviewSource=none) for {network}/{channel}.")


def live_decisions(events: Iterable[tuple], refresh_secs: int) -> str:
    """events: ContextStore.recent_global_events() tuples --
    (ts, network, channel, event_type, nick, host, detail), newest
    first."""
    events = list(events)
    if not events:
        return "<p>No events observed yet.</p>"
    rows = []
    for ts, network, channel, event_type, nick, host, detail in events:
        when = (
            datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S")
            if isinstance(ts, (int, float)) else "?"
        )
        rows.append(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
            "<td>%s</td><td>%s</td></tr>" % (
                escape(when), escape(str(network)), escape(str(channel)),
                escape(str(event_type)), escape(str(nick)), escape(str(host)),
                escape(str(detail)),
            )
        )
    return (
        "<p>Auto-refreshing every %ds. <a href=\"/panel/live\">back to live index</a></p>"
        "<table><tr><th>time</th><th>network</th><th>channel</th><th>type</th>"
        "<th>nick</th><th>host</th><th>detail</th></tr>%s</table>" % (
            refresh_secs, "".join(rows),
        )
    )


def _command_syntax_and_help(doc: str | None) -> Tuple[str, str]:
    """Splits a command method's raw __doc__ into (syntax, description),
    the same two pieces supybot's own callbacks.getHelp() shows on IRC --
    built independently rather than calling that function directly,
    since it wraps the syntax in mIRC bold control codes (meant for a
    PRIVMSG, not HTML) and pulls in channel/network-scoped config
    (conf.supybot.reply.showSimpleSyntax) via thread-local `dynamic`
    state that isn't set on the HTTP server thread. The convention every
    command docstring in this codebase already follows (wrap()'s own
    error-reply mechanism depends on it too): first line is the argument
    syntax, a blank line, then free-form prose description."""
    if not doc or not doc.strip():
        return "", "(no help available)"
    lines = doc.strip().splitlines()
    syntax = lines[0].strip()
    description = " ".join(line.strip() for line in lines[1:] if line.strip())
    return syntax, description or "(no description)"


def commands_list(entries: Iterable[Tuple[str, Iterable[Tuple[str, str | None]]]]) -> str:
    """entries: iterable of (plugin_name, [(command_name, raw_docstring), ...])
    -- already filtered by the caller to public plugins only (see
    http.py's _route_commands, which mirrors the same public/private
    gating scripts/bootstrap_runtime.py and plugins/Misc/plugin.py's
    patched `list` command already enforce -- this page must not
    re-open that hole). `raw_docstring` is the command method's own
    __doc__, unparsed -- may be None (e.g. a dispatcher command with no
    docstring of its own)."""
    entries = sorted(entries)
    if not entries:
        return "<p>No public plugins loaded.</p>"
    blocks = []
    for plugin_name, commands in entries:
        commands = sorted(commands, key=lambda c: c[0])
        if commands:
            items = []
            for cname, doc in commands:
                syntax, description = _command_syntax_and_help(doc)
                usage = f"{cname} {syntax}".strip()
                items.append(
                    f"<li><code>{escape(usage)}</code><br>"
                    f"<span class=\"cmd-help\">{escape(description)}</span></li>"
                )
            blocks.append(f"<h2>{escape(plugin_name)}</h2><ul>{''.join(items)}</ul>")
        else:
            blocks.append(f"<h2>{escape(plugin_name)}</h2><p>(no commands)</p>")
    return "".join(blocks)


def scans_table(records: Iterable[dict], requested_n: int) -> str:
    """records: shild-py v2 shadow_decisions.jsonl rows, oldest-first
    (same order plugins/WebPanel/stats.tail_records returns them in).
    Rendered newest-first."""
    records = list(records)
    if not records:
        return "<p>No shadow-mode decisions recorded yet.</p>"
    rows = []
    for r in reversed(records):
        ts = r.get("ts")
        when = (
            datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
            if isinstance(ts, (int, float)) else "?"
        )
        fused = r.get("fused") or {}
        action = fused.get("action", "?")
        confidence = fused.get("confidence")
        conf_str = f"{confidence:.2f}" if isinstance(confidence, (int, float)) else "?"
        source = fused.get("source", "?")
        rows.append(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
            "<td>%s</td><td>%s</td><td>%s</td></tr>" % (
                escape(when), escape(str(r.get("network", ""))),
                escape(str(r.get("channel", ""))), escape(str(r.get("nick", ""))),
                escape(str(r.get("host", ""))), escape(str(action)),
                escape(conf_str), escape(str(source)),
            )
        )
    return (
        "<p>Last %d scanned host(s) (requested %d).</p>"
        "<table><tr><th>time</th><th>network</th><th>channel</th><th>nick</th>"
        "<th>host</th><th>action</th><th>confidence</th><th>source</th></tr>"
        "%s</table>" % (len(records), requested_n, "".join(rows))
    )


# --- Controls (write surface, 2026-08-24) -----------------------------------


def csrf_field(token: str) -> str:
    return f'<input type="hidden" name="csrf" value="{escape(token)}">'


def flash_banner(level: str, message: str) -> str:
    """`level` is "ok" or "err" (see controls.FLASH's own two-tuples) --
    anything else falls back to "err" styling rather than rendering
    unclassed, so an unrecognized level fails toward the more visible
    treatment instead of silently blending into the page."""
    css_class = "flash-ok" if level == "ok" else "flash-err"
    return f'<p class="{css_class}">{escape(message)}</p>'


def controls_unavailable(plugin_name: str) -> str:
    return simple_message(f"{plugin_name} isn't loaded -- nothing to show or change here.")


def _switch_row(switch, current: "bool | None", loaded: bool, token: str) -> str:
    if not loaded:
        return (
            f"<tr><td>{escape(switch.label)}</td>"
            f"<td colspan=\"2\">({escape(switch.plugin)} not loaded)</td></tr>"
        )
    state_label = switch.true_state_label if current else switch.false_state_label
    state_class = "switch-armed" if (current == switch.true_means_armed) else "switch-safe"
    target_value = not current
    action_label = (
        switch.to_true_action_label if target_value else switch.to_false_action_label
    )
    confirm_html = ""
    if target_value == switch.dangerous_value:
        confirm_html = (
            '<label class="dangerous-confirm">'
            '<input type="checkbox" name="confirm" value="1" required> '
            "I understand this makes enforcement MORE active</label> "
        )
    form = (
        '<form class="inline-form" method="post" action="/panel/controls/killswitch">'
        f'<input type="hidden" name="key" value="{escape(switch.key)}">'
        f'<input type="hidden" name="value" value="{"true" if target_value else "false"}">'
        f"{csrf_field(token)}{confirm_html}"
        f'<button type="submit">{escape(action_label)}</button>'
        "</form>"
    )
    return (
        f'<tr><td>{escape(switch.label)}</td>'
        f'<td class="{state_class}">{escape(state_label)}</td><td>{form}</td></tr>'
    )


def _ignore_section(title: str, target: str, hosts: Iterable[str], token: str) -> str:
    """One plugin's ignore list with a Remove button per host. The
    remove form carries the plugin as `target` so it only touches this
    list."""
    parts = [f"<h2>{escape(title)}</h2>"]
    ordered = sorted(hosts)
    if ordered:
        items = "".join(
            "<li><code>%s</code> "
            '<form class="inline-form" method="post" action="/panel/controls/ignore">'
            '<input type="hidden" name="action" value="remove">'
            '<input type="hidden" name="target" value="%s">'
            '<input type="hidden" name="host" value="%s">%s'
            '<button type="submit">Remove</button></form></li>' % (
                escape(h), escape(target), escape(h), csrf_field(token),
            )
            for h in ordered
        )
        parts.append(f"<ul>{items}</ul>")
    else:
        parts.append("<p>(empty)</p>")
    return "".join(parts)


def controls_overview(
    switches: Iterable[Tuple[object, "bool | None", bool]],
    ignore_hosts: Iterable[str],
    channels: Iterable[Tuple[str, str]],
    token: str,
    flash_html: str,
    write_enabled: bool,
    spamguard_ignore_hosts: "Iterable[str] | None" = None,
) -> str:
    """switches: (GlobalSwitch, current_value_or_None_if_unloaded, loaded)
    tuples, in controls.GLOBAL_SWITCHES order. ignore_hosts: Shild's
    current ignoreList. channels: (network, channel) pairs known to the
    per-channel-toggle warm pass -- see plugin.py's periodic warm event.
    spamguard_ignore_hosts: SpamGuard's protection.ignoreHosts, or None
    when SpamGuard isn't loaded."""
    if not write_enabled:
        return (
            flash_html
            + "<p>Writing from the panel is currently disabled "
              "(<code>plugins.WebPanel.writeEnabled</code> is False).</p>"
        )

    armed_true = [s for s in switches if s[0].true_means_armed]
    safe_true = [s for s in switches if not s[0].true_means_armed]

    def _section(title: str, rows) -> str:
        body = "".join(_switch_row(s, cur, loaded, token) for s, cur, loaded in rows)
        return f"<h2>{escape(title)}</h2><table>{body}</table>"

    parts = [flash_html]
    parts.append(_section("Kill switches (True = safe)", safe_true))
    parts.append(_section("Arm switches (True = armed)", armed_true))

    parts.append(_ignore_section("Shild ignore list", "shild", ignore_hosts, token))
    if spamguard_ignore_hosts is None:
        parts.append("<h2>SpamGuard ignore list</h2><p>SpamGuard plugin not running.</p>")
    else:
        parts.append(_ignore_section(
            "SpamGuard ignore list", "spamguard", spamguard_ignore_hosts, token))
    parts.append(
        '<form method="post" action="/panel/controls/ignore">'
        '<input type="hidden" name="action" value="add">'
        'Add host, IP or cloak: <input type="text" name="host" placeholder="203.0.113.5 or user/name"> '
        'to <select name="target">'
        '<option value="both" selected>Shild and SpamGuard</option>'
        '<option value="shild">Shild only</option>'
        '<option value="spamguard">SpamGuard only</option>'
        "</select>"
        f'{csrf_field(token)} <button type="submit">Add</button>'
        "</form>"
        "<p><em>Host, IP or cloak only -- a nick isn't accepted here since resolving one needs live "
        "IRC state this page can't safely touch. Use <code>shildignore</code> on IRC for a "
        "nick.</em></p>"
    )

    parts.append("<h2>Channels</h2>")
    ch = sorted(channels)
    if ch:
        items = "".join(
            '<li><a href="/panel/controls/channel/%s/%s">%s / %s</a></li>' % (
                urllib.parse.quote(network, safe=""), urllib.parse.quote(channel, safe=""),
                escape(network), escape(channel),
            )
            for network, channel in ch
        )
        parts.append(f"<ul>{items}</ul>")
    else:
        parts.append("<p>No channels warmed up yet -- check back shortly.</p>")

    parts.append('<p><a href="/panel/controls/terms">manage SpamGuard terms</a> | '
                 '<a href="/panel/controls/hostbans">known bad hosts</a> | '
                 '<a href="/panel/settings">settings</a></p>')
    return "".join(parts)


def controls_channel(
    network: str,
    channel: str,
    rows: Iterable[Tuple[str, str, str, bool, bool]],
    token: str,
    flash_html: str,
    write_enabled: bool,
) -> str:
    """rows: (key, label, help_text, current_value, ready) tuples, in
    controls.CHANNEL_TOGGLES order. `ready` mirrors
    controls.channel_nodes_ready -- an unready toggle shows a disabled
    note instead of a form, since a write would be refused anyway.

    `write_enabled` (2026-08-24 fix, found via code review): matches
    controls_overview's own early-return -- without this, a viewer with
    writeEnabled=False still saw full per-channel toggle state AND live-
    looking forms with valid CSRF tokens here, inconsistent with the
    overview page's "hide it all" behavior for the exact same setting.
    The underlying write was ALWAYS safely blocked server-side regardless
    (_dispatch_post checks writeEnabled first, before any route), so this
    was a UX/consistency bug, not a security hole -- fixed anyway, since
    a form that always 403s on submit is a real, confusing dead end."""
    if not write_enabled:
        return (
            flash_html
            + "<p>Writing from the panel is currently disabled "
              "(<code>plugins.WebPanel.writeEnabled</code> is False).</p>"
        )
    body_rows = []
    for key, label, help_text, current, ready in rows:
        if not ready:
            body_rows.append(
                f"<tr><td>{escape(label)}</td><td colspan=\"2\">"
                "(not warmed up yet -- check back shortly)</td></tr>"
            )
            continue
        state_class = "state-on" if current else "state-off"
        state_label = "on" if current else "off"
        target = not current
        form = (
            '<form class="inline-form" method="post" '
            f'action="/panel/controls/channel/{urllib.parse.quote(network, safe="")}/'
            f'{urllib.parse.quote(channel, safe="")}">'
            f'<input type="hidden" name="key" value="{escape(key)}">'
            f'<input type="hidden" name="value" value="{"true" if target else "false"}">'
            f"{csrf_field(token)}"
            f'<button type="submit">Turn {"on" if target else "off"}</button>'
            "</form>"
        )
        body_rows.append(
            f'<tr class="toggle-row"><td>{escape(label)}'
            f'<br><span class="cmd-help">{escape(help_text)}</span></td>'
            f'<td class="{state_class}">{state_label}</td><td>{form}</td></tr>'
        )
    return (
        flash_html
        + f"<p>{escape(network)} / {escape(channel)} -- "
          '<a href="/panel/controls">back to controls</a></p>'
        + f"<table>{''.join(body_rows)}</table>"
    )


def _preview_form(categories: Iterable[str], category: str, text: str, days: int) -> str:
    options = "".join(
        '<option value="%s"%s>%s</option>' % (
            escape(c), " selected" if c == category else "", escape(c))
        for c in categories)
    return (
        '<form method="get" action="/panel/controls/terms/preview">'
        "Preview a term before adding it: "
        f'<select name="category">{options}</select> '
        f'<input type="text" name="text" size="40" value="{escape(text)}"> '
        f'last <input type="number" name="days" min="1" max="60" value="{int(days)}" '
        'size="3"> days <button type="submit">Preview</button></form>'
    )


def term_preview(categories: Iterable[str], category: str, text: str, result,
                 token: str, can_add: bool) -> str:
    """Results of a term preview (termpreview.Result), with the same form
    to run another one and, when writing is allowed, a button to add the
    term as previewed."""
    categories = list(categories)
    if result is None:
        return _preview_form(categories, category, text, 7)
    parts = [_preview_form(categories, category, text, result.days)]
    if not result.supported:
        parts.append(f"<p>{escape(result.note)}</p>")
        return "".join(parts)
    if result.matches == 0:
        verdict = (
            f"<p>No hits in the last {result.days} days: this term would not have "
            "caught anyone.</p>")
    else:
        verdict = (
            f"<p>In the last {result.days} days this term would have hit "
            f"<strong>{result.people}</strong> different "
            f"{'person' if result.people == 1 else 'people'} "
            f"(<strong>{result.matches}</strong> "
            f"{'event' if result.matches == 1 else 'events'}). Check that none of "
            "them are people you want to keep.</p>")
    parts.append(verdict)
    rows = [
        ("log files read", str(result.files)),
        ("lines scanned", str(result.lines)),
    ]
    parts.append("<table>" + "".join(
        f"<tr><th>{escape(k)}</th><td>{escape(v)}</td></tr>" for k, v in rows) + "</table>")
    if result.truncated:
        parts.append("<p>The log directory was too large to scan fully, so these "
                     "numbers are a lower bound.</p>")
    if result.samples:
        parts.append("<h2>Samples</h2>")
        body = "".join(
            "<tr><td>%s</td><td>%s / %s</td><td><code>%s</code></td><td>%s</td>"
            "<td>%s</td></tr>" % (
                escape(s["ts"]), escape(s["network"]), escape(s["channel"]),
                escape(s["nick"]), escape(s["field"]), escape(s["text"]))
            for s in result.samples)
        parts.append(
            "<table><tr><th>time</th><th>channel</th><th>nick</th><th>matched</th>"
            f"<th>text</th></tr>{body}</table>")
    if can_add:
        parts.append(
            '<form method="post" action="/panel/controls/terms/add">'
            f'<input type="hidden" name="category" value="{escape(category)}">'
            f'<input type="hidden" name="text" value="{escape(text)}">'
            f'{csrf_field(token)} <button type="submit">Add this term</button></form>')
    return "".join(parts)


def controls_hostbans(records: Iterable[dict], token: str, flash_html: str,
                      write_enabled: bool) -> str:
    """records: SpamGuard.web_hostbans() dicts (host, field, term_text,
    term_id, hit_count, last_seen_at, network, channel, active). The store is
    shared by every network, so a host banned anywhere shows once, with where
    it was first banned."""
    if not write_enabled:
        return (
            flash_html
            + "<p>Writing from the panel is currently disabled "
              "(<code>plugins.WebPanel.writeEnabled</code> is False).</p>"
        )
    parts = [
        flash_html,
        "<p>Hosts SpamGuard has banned. A host here is announced in the relay channel "
        "when it joins any watched channel on any network (watch mode). Remove one "
        "that was a false positive.</p>",
    ]
    records = list(records)
    if not records:
        parts.append("<p>No host-ban records.</p>")
        return "".join(parts)
    now = datetime.datetime.now().timestamp()
    rows = []
    for r in records:
        last = r.get("last_seen_at") or 0.0
        age = f"{(now - last) / 86400:.1f}d ago" if last else "?"
        origin = (f"{r.get('network')}/{r.get('channel')}" if r.get("network") else "?")
        status = "active" if r.get("active") else "expired"
        host = str(r.get("host", ""))
        form = (
            '<form class="inline-form" method="post" action="/panel/controls/hostbans/remove">'
            f'<input type="hidden" name="host" value="{escape(host)}">'
            f"{csrf_field(token)}"
            '<button type="submit">Remove</button></form>'
        )
        rows.append(
            "<tr><td><code>%s</code></td><td>%s</td><td>%s: <code>%s</code> [id:%s]</td>"
            "<td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                escape(host), escape(origin), escape(str(r.get("field", ""))),
                escape(str(r.get("term_text", ""))), escape(str(r.get("term_id", ""))),
                escape(str(r.get("hit_count", 0))), escape(age), escape(status), form,
            )
        )
    parts.append(
        "<table><tr><th>host</th><th>first banned in</th><th>why</th><th>hits</th>"
        "<th>last seen</th><th>status</th><th></th></tr>" + "".join(rows) + "</table>")
    return "".join(parts)


def controls_terms(
    add_categories: Iterable[str],
    terms: Iterable[Tuple[int, str, str, str, float]],
    token: str,
    flash_html: str,
    write_enabled: bool,
) -> str:
    """terms: (id, category, text, added_by, added_at) tuples across ALL
    of TermStore's 8 storage categories (see terms.CATEGORIES) --
    `add_categories` (the 6 IRC-facing ones) is only for the add form's
    <select>; removal is always by id, unambiguous across all 8.

    `write_enabled` (2026-08-24 fix, found via code review) -- same
    consistency fix as controls_channel's own write_enabled param above;
    see its docstring for the full reasoning."""
    if not write_enabled:
        return (
            flash_html
            + "<p>Writing from the panel is currently disabled "
              "(<code>plugins.WebPanel.writeEnabled</code> is False).</p>"
        )
    terms = sorted(terms, key=lambda t: t[0])
    parts = [flash_html]
    parts.append(_preview_form(add_categories, "word", "", 7))
    parts.append(
        '<form method="post" action="/panel/controls/terms/add">'
        "Category: "
        '<select name="category">'
        + "".join(f'<option value="{escape(c)}">{escape(c)}</option>' for c in add_categories)
        + "</select> "
        'Text: <input type="text" name="text" size="40">'
        f'{csrf_field(token)} <button type="submit">Add</button>'
        "</form>"
    )
    if not terms:
        parts.append("<p>No terms yet.</p>")
        return "".join(parts)
    rows = []
    for term_id, category, text, added_by, added_at in terms:
        when = (
            datetime.datetime.fromtimestamp(added_at).strftime("%Y-%m-%d %H:%M")
            if added_at else "?"
        )
        remove_form = (
            '<form class="inline-form" method="post" action="/panel/controls/terms/remove">'
            f'<input type="hidden" name="term_id" value="{term_id}">'
            f"{csrf_field(token)}"
            '<button type="submit">Remove</button></form>'
        )
        rows.append(
            "<tr><td>%d</td><td>%s</td><td><code>%s</code></td><td>%s</td>"
            "<td>%s</td><td>%s</td></tr>" % (
                term_id, escape(category), escape(text), escape(added_by),
                escape(when), remove_form,
            )
        )
    parts.append(
        "<table><tr><th>id</th><th>category</th><th>text</th><th>added by</th>"
        "<th>added</th><th></th></tr>" + "".join(rows) + "</table>"
    )
    return "".join(parts)


# --- Action history (/panel/history) ---------------------------------------

_HISTORY_DAYS_OPTIONS = (("", "all time"), ("1", "1 day"), ("7", "7 days"),
                         ("30", "30 days"), ("90", "90 days"))


def _history_select(name: str, choices, current: str) -> str:
    options = ['<option value="">(all)</option>']
    for c in choices:
        selected = " selected" if c == current else ""
        options.append(
            f'<option value="{escape(c)}"{selected}>{escape(c)}</option>')
    return f'<select name="{escape(name)}">{"".join(options)}</select>'


def _back_field(back: str) -> str:
    return f'<input type="hidden" name="back" value="{escape(back)}">' if back else ""


def _undo_cell(r, token: str, back: str = "") -> str:
    """An Undo button for a real native ban, empty for anything else (quiets,
    X-routed bans and rows without a host cannot be lifted this way)."""
    undoable = (bool(token) and r.is_action and r.via != "x" and bool(r.host)
                and r.action in ("kban", "ban"))
    if not undoable:
        return "<td></td>"
    return (
        '<td><form class="inline-form" method="post" action="/panel/controls/history/undo">'
        f'<input type="hidden" name="network" value="{escape(r.network)}">'
        f'<input type="hidden" name="channel" value="{escape(r.channel)}">'
        f'<input type="hidden" name="host" value="{escape(r.host)}">'
        f"{csrf_field(token)}{_back_field(back)}"
        '<button type="submit">Undo</button></form></td>'
    )


def _review_cell(r, token: str, review, back: str = "") -> str:
    """Right/Wrong buttons for a Shild enforcement ban (r.ban_id set --
    SpamGuard rows and Shild warn-tier silences have none, and get
    nothing). A ban that already has a verdict shows it instead of the
    buttons; the POST route independently refuses a second record, so a
    stale page can never silently double-log."""
    if r.ban_id is None:
        return "<td></td>"
    if review is not None:
        verdict = "correct" if review.get("verdict") == "ban" else "wrong"
        reviewer = review.get("reviewer") or "?"
        note = review.get("note") or ""
        suffix = f" ({escape(note)})" if note else ""
        return f'<td>marked {verdict} by {escape(reviewer)}{suffix}</td>'
    if not token:
        return "<td></td>"
    return (
        '<td><form class="inline-form" method="post" '
        'action="/panel/controls/history/review">'
        f'<input type="hidden" name="ban_id" value="{r.ban_id}">'
        f"{csrf_field(token)}{_back_field(back)}"
        '<button type="submit" name="verdict" value="right">Right</button> '
        '<button type="submit" name="verdict" value="wrong">Wrong</button>'
        "</form></td>"
    )


_ALLOW_MARK_TEXT = {"allow": "marked correct", "warn": "marked: should warn",
                    "ban": "marked: should ban"}


def _allow_review_cell(r, token: str, marks: dict, back: str = "") -> str:
    """Was letting this one in right? The mark can be changed later."""
    key = history.row_key(r.network, r.channel, r.host, r.ts)
    mark = _ALLOW_MARK_TEXT.get(marks.get(key), "")
    said = f"<strong>{mark}</strong> " if mark else ""
    if not token:
        return f"<td>{said}</td>"
    return (
        f'<td>{said}<form class="inline-form allow-form" method="post" '
        'action="/panel/controls/history/allowreview">'
        f'<input type="hidden" name="key" value="{escape(key)}">'
        f"{csrf_field(token)}{_back_field(back)}"
        '<button type="submit" name="verdict" value="allow">Right</button> '
        '<button type="submit" name="verdict" value="warn">Should warn</button> '
        '<button type="submit" name="verdict" value="ban">Should ban</button>'
        "</form></td>"
    )


def history_page(rows, matched_count: int, max_rows: int, filters: dict,
                 options: dict, undo_token: str = "", review_token: str = "",
                 reviews: "dict | None" = None,
                 allow_marks: "dict | None" = None) -> str:
    """rows: the CAPPED, already-filtered, ID-sorted list of
    history.Row objects to display. matched_count: how many rows passed
    the filters BEFORE the cap -- the two differ exactly when the page
    hit historyMaxRows. filters: the current query values (strings, ""
    = unset) used to re-render the GET form's selections. options:
    {field: sorted distinct values seen in the scanned window} for the
    filter dropdowns -- a channel with no recent rows simply isn't
    offered, which is honest (there's nothing to filter to)."""
    current = {k: str(filters.get(k) or "") for k in
               ("network", "channel", "plugin", "outcome")}
    id_current = str(filters.get("id") or "")
    days_current = str(filters.get("days") or "")
    include = bool(filters.get("include"))
    # Carried by the Undo and Right/Wrong forms so they return to this view.
    back = urllib.parse.urlencode(
        [(k, v) for k, v in [("id", id_current)] + list(current.items())
         + [("days", days_current), ("include", "1" if include else "")] if v])

    days_options = "".join(
        f'<option value="{v}"{" selected" if v == days_current else ""}>'
        f'{escape(label)}</option>'
        for v, label in _HISTORY_DAYS_OPTIONS
    )
    form = (
        '<form class="history-filters" method="get" action="/panel/history">'
        'ID <input type="number" name="id" min="1" '
        f'value="{escape(id_current)}"> '
        f'network {_history_select("network", options.get("network", ()), current["network"])} '
        f'channel {_history_select("channel", options.get("channel", ()), current["channel"])} '
        f'plugin {_history_select("plugin", options.get("plugin", ()), current["plugin"])} '
        f'outcome {_history_select("outcome", options.get("outcome", ()), current["outcome"])} '
        f'days <select name="days">{days_options}</select> '
        '<label><input type="checkbox" name="include" value="1"'
        f'{" checked" if include else ""}> include non-actions</label> '
        '<button type="submit">Filter</button></form>'
    )

    if matched_count == 0:
        return (
            form
            + "<p>No matching entries. The action logs may be empty, "
              "missing, or nothing in the scanned window matches these "
              "filters.</p>"
        )

    parts = [form]
    if len(rows) < matched_count:
        parts.append(
            f"<p>{matched_count} row(s) matched -- showing the first "
            f"{len(rows)} (page cap {max_rows}).</p>"
        )
    else:
        parts.append(f"<p>{matched_count} row(s) matched.</p>")

    reviews = reviews or {}
    allow_marks = allow_marks or {}
    body_rows = []
    for r in rows:
        when = (
            datetime.datetime.fromtimestamp(r.ts).strftime("%Y-%m-%d %H:%M:%S")
            if isinstance(r.ts, (int, float)) else "?"
        )
        via = " (via X)" if r.via == "x" else ""
        cls = "" if r.is_action else ' class="history-would"'
        body_rows.append(
            f"<tr{cls}><td>{'' if r.ban_id is None else int(r.ban_id)}</td>"
            f"<td>{escape(when)}</td><td>{escape(r.network)}</td>"
            f"<td>{escape(r.channel)}</td><td>{escape(r.nick)}</td>"
            f"<td>{escape(r.host)}</td><td>{escape(r.plugin)}</td>"
            f"<td>{escape(r.action + via)}</td><td>{escape(r.detail)}</td>"
            f"<td>{escape(r.outcome)}</td>{_undo_cell(r, undo_token, back)}"
            + (_allow_review_cell(r, review_token, allow_marks, back)
               if history.is_allow_row(r) else
               _review_cell(r, review_token, reviews.get(r.ban_id), back))
            + "</tr>"
        )
    parts.append(
        "<table class=\"history-table\"><tr><th>ID</th><th>time</th><th>network</th><th>channel</th>"
        "<th>nick</th><th>host</th><th>plugin</th><th>action</th>"
        "<th>detail</th><th>outcome</th><th></th><th>review</th></tr>"
        + "".join(body_rows) + "</table>"
        "<p class=\"cmd-help\">Greyed rows are decisions the bot did "
        "<em>not</em> act on (killswitch, observe-only, exempt, "
        "ignored-host, not-opped, or a Shild shadow decision with no "
        "matching action record) -- shown only when \"include "
        "non-actions\" is ticked.</p>"
    )
    return "".join(parts)


# --- Devin second opinions (/panel/devin) ------------------------------------


def _devin_mark_text(record: dict, mark) -> str:
    if mark not in ("allow", "warn", "ban"):
        return ""
    verdict = "Devin right" if mark == record.get("action") else "Devin wrong"
    return f"{mark} ({verdict})"


def _devin_mark_cell(record: dict, token: str, mark) -> str:
    if not record.get("ok"):
        return "<td></td>"
    text = _devin_mark_text(record, mark)
    shown = f"<strong>{escape(text)}</strong> " if text else ""
    if not token:
        return f"<td>{shown}</td>"
    return (
        f'<td>{shown}<form class="inline-form" method="post" '
        'action="/panel/controls/devin/review">'
        f'<input type="hidden" name="key" value="{escape(devinview.review_key(record))}">'
        f"{csrf_field(token)}"
        '<button type="submit" name="verdict" value="allow">Allow</button> '
        '<button type="submit" name="verdict" value="warn">Warn</button> '
        '<button type="submit" name="verdict" value="ban">Ban</button>'
        "</form></td>"
    )


def devin_switch(switch, current: "bool | None", token: str) -> str:
    """The arm/disarm button, same form as on the controls page but coming
    back to the devin tab. Without a token only the state is shown."""
    if current is None:
        return "<p>Devin banning: Shild is not loaded.</p>"
    if not token:
        state = switch.true_state_label if current else switch.false_state_label
        return f"<p>Devin banning: {escape(state)}</p>"
    row = _switch_row(switch, current, True, token).replace(
        "</form>", '<input type="hidden" name="back" value="devin"></form>')
    return f"<table>{row}</table>"


def devin_recent_section(rows: list, reviews: dict) -> str:
    """The overview's short list of Devin's newest answers."""
    head = '<h2>Devin, last 5</h2><p><a href="/panel/devin">all answers</a></p>'
    if not rows:
        return head + "<p>No answers logged yet.</p>"
    body = []
    for r in rows:
        cells = (_devin_when(r), f"{r.get('network', '?')}/{r.get('channel', '?')}",
                 r.get("nick") or "", _devin_said(r), _devin_did(r),
                 _devin_mark_text(r, reviews.get(devinview.review_key(r))))
        body.append("<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in cells)
                    + "</tr>")
    return (head + "<table><tr><th>time</th><th>channel</th><th>nick</th>"
            "<th>Devin said</th><th>bot did</th><th>your mark</th></tr>"
            + "".join(body) + "</table>")


def _devin_when(r: dict) -> str:
    ts = r.get("ts")
    return (datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
            if isinstance(ts, (int, float)) else "?")


def _devin_said(r: dict) -> str:
    if not r.get("ok"):
        return f"failed: {r.get('error') or '?'}"
    confidence = r.get("confidence")
    advice = str(r.get("action") or "?")
    if isinstance(confidence, (int, float)):
        advice += f" ({confidence:.0%})"
    return advice


def _devin_did(r: dict) -> str:
    did = str(r.get("bot_action") or "")
    return f"{did}, then banned by Devin" if r.get("banned") else did


def devin_page(online: bool, reason: str, enabled: bool, rows: list,
               token: str = "", reviews: "dict | None" = None,
               switch_html: str = "") -> str:
    """rows: devin_advice.jsonl records, newest first. Every value comes from
    a log that holds strangers' nicks and a model's own words: escape all."""
    state = "online" if online else f"offline: {reason}"
    head = (f"<p><strong>Devin is {escape(state)}</strong>; "
            f"second opinions: {'on' if enabled else 'off'}.</p>"
            "<p>Devin bans only while armed, and only when the classifier says ban, "
            "DroneBL lists the host, or an IP score is 50 or more.</p>" + switch_html)
    if not rows:
        return head + "<p>No answers logged yet.</p>"
    reviews = reviews or {}
    marked = [_devin_mark_text(r, reviews.get(devinview.review_key(r)))
              for r in rows if r.get("ok")]
    right = sum(1 for m in marked if m.endswith("(Devin right)"))
    unmarked = marked.count("")
    head += (f"<p>Your marks: Devin right {right}, wrong "
             f"{len(marked) - right - unmarked}, not marked {unmarked}.</p>"
             "<p>Press what the right call was. A mark changes no ban; Devin sees "
             "your newest six as examples.</p>")
    body = []
    for r in rows:
        cells = (_devin_when(r), f"{r.get('network', '?')}/{r.get('channel', '?')}",
                 r.get("nick") or "", r.get("host") or "", _devin_said(r),
                 _devin_did(r), r.get("reason") or "")
        body.append("<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in cells)
                    + _devin_mark_cell(r, token, reviews.get(devinview.review_key(r)))
                    + "</tr>")
    return (head + "<table><tr><th>time</th><th>channel</th><th>nick</th>"
            "<th>host</th><th>Devin said</th><th>bot did</th><th>reason</th>"
            "<th>right call?</th></tr>"
            + "".join(body) + "</table>")


# --- Panel audit log (/panel/audit) ----------------------------------------


def audit_page(rows, matched_count: int, max_rows: int, filters: dict,
               actions) -> str:
    """rows: the CAPPED, already-filtered, newest-first list of
    audit_view.AuditRow objects to display. matched_count: how many rows
    passed the filters BEFORE the cap -- the two differ exactly when the
    page hit auditMaxRows. filters: the current query values (strings, ""
    = unset, days an int) used to re-render the GET form's selections.
    actions: sorted distinct action names seen in the scanned window,
    for the action dropdown."""
    current_action = str(filters.get("action") or "")
    actor_value = str(filters.get("actor") or "")
    days_current = str(filters.get("days") or "")

    action_options = ['<option value="">(all)</option>'] + [
        f'<option value="{escape(a)}"{" selected" if a == current_action else ""}>'
        f'{escape(a)}</option>'
        for a in actions
    ]
    days_options = "".join(
        f'<option value="{v}"{" selected" if v == days_current else ""}>'
        f'{escape(label)}</option>'
        for v, label in _HISTORY_DAYS_OPTIONS
    )
    form = (
        '<form class="history-filters" method="get" action="/panel/audit">'
        f'action <select name="action">{"".join(action_options)}</select> '
        f'actor <input type="text" name="actor" value="{escape(actor_value)}" '
        'placeholder="(any)"> '
        f'days <select name="days">{days_options}</select> '
        '<button type="submit">Filter</button></form>'
    )

    if matched_count == 0:
        return (
            form
            + "<p>No audit entries. The panel's audit log may be "
              "empty, missing, or nothing in the scanned window matches "
              "these filters.</p>"
        )

    parts = [form]
    if len(rows) < matched_count:
        parts.append(
            f"<p>{matched_count} row(s) matched -- showing the newest "
            f"{len(rows)} (page cap {max_rows}).</p>"
        )
    else:
        parts.append(f"<p>{matched_count} row(s) matched.</p>")

    body_rows = []
    for r in rows:
        when = (
            datetime.datetime.fromtimestamp(r.ts).strftime("%Y-%m-%d %H:%M:%S")
            if isinstance(r.ts, (int, float)) else "?"
        )
        body_rows.append(
            f"<tr><td>{escape(when)}</td><td>{escape(r.action)}</td>"
            f"<td>{escape(r.actor)}</td><td>{escape(r.client_ip)}</td>"
            f"<td>{escape(audit_view.format_detail(r.detail))}</td></tr>"
        )
    parts.append(
        "<table><tr><th>time</th><th>action</th><th>actor</th>"
        "<th>ip</th><th>detail</th></tr>"
        + "".join(body_rows) + "</table>"
        "<p class=\"cmd-help\">Every change made through this panel's "
        "write routes, newest first -- see plugins.WebPanel.auditPath "
        "for the underlying log.</p>"
    )
    return "".join(parts)


# --- Settings editor (/panel/settings, 2026-12-04) -------------------------


def _settings_row(setting, current: str, default: str, help_text: str,
                  input_value: str, token: str, can_write: bool) -> str:
    """One allowlisted setting: label + registry help + optional reload
    note, current/default values, and (only when can_write) an edit form
    posting to /panel/controls/settings/set. `setting` is a
    settings.Setting; every dynamic string is escaped here -- the form's
    prefilled value is registry data, same trust level as an IRC nick."""
    # The description sits behind an (i): shown on hover, or on focus so a
    # tap or the keyboard can open it too. CSS only, no script.
    tip = escape(help_text)
    if setting.note:
        tip += f"<br><em>{escape(setting.note)}</em>"
    sub = (' <span class="helpmark" tabindex="0" role="note" aria-label="About this setting">i'
           f'<span class="tip">{tip}</span></span>')
    if can_write:
        confirm = ""
        if setting.risky is not None or setting.risky_on_removal:
            confirm = (
                '<label class="dangerous-confirm settings-confirm">'
                '<input type="checkbox" name="confirm" value="1"> '
                "I understand this change can arm real enforcement</label> "
            )
        form = (
            '<form method="post" action="/panel/controls/settings/set">'
            f'<input type="hidden" name="key" value="{escape(setting.key)}">'
            f'<input type="text" name="value" size="32" value="{escape(input_value)}"> '
            f"{csrf_field(token)}{confirm}"
            '<button type="submit">Save</button></form>'
        )
    else:
        form = ""
    return (
        f"<tr><td>{escape(setting.label)}{sub}</td>"
        f"<td>{escape(current)}</td><td>{escape(default)}</td><td>{form}</td></tr>"
    )


def settings_page(groups, token: str, flash_html: str,
                  write_enabled: bool) -> str:
    """groups: (plugin_name, loaded, rows) tuples in
    settings.plugins_in_order() order; rows are (setting, current_text,
    default_text, help_text, input_value) -- current/default/input
    already formatted by the caller via settings.display_value /
    canonical_current. A plugin that isn't loaded renders its name and
    "not loaded" with no rows and no form, per the page's contract."""
    parts = [flash_html]
    if not write_enabled:
        parts.append(
            "<p>Writing from the panel is currently disabled "
            "(<code>plugins.WebPanel.writeEnabled</code> is False) -- "
            "values below are shown read-only.</p>")
    for plugin_name, loaded, rows in groups:
        parts.append(f"<h2>{escape(plugin_name)}</h2>")
        if not loaded:
            parts.append("<p>not loaded</p>")
            continue
        if not rows:
            parts.append("<p>(no editable settings)</p>")
            continue
        body = "".join(
            _settings_row(setting, current, default, help_text,
                          input_value, token, write_enabled)
            for setting, current, default, help_text, input_value in rows
        )
        parts.append(
            '<table class="settings"><tr><th>setting</th><th>current</th><th>default</th>'
            f"<th></th></tr>{body}</table>")
    return "".join(parts)
