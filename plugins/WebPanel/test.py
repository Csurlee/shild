"""Limnoria PluginTestCase tests for WebPanel -- covers the HTTP/auth
wiring in http.py + plugin.py that tests/test_webpanel_auth.py (the pure
pytest suite) can't reach, since that needs supybot's actual httpserver
routing and request/response objects.

Two TestCase classes: WebPanelHTTPTestCase loads ONLY WebPanel (proving
every route -- including the Shild-backed ones -- degrades to a real 200
with a "not loaded" notice rather than erroring, since a WebPanel deploy
must not assume Shild is present); WebPanelWithShildTestCase loads both,
to exercise the real overview/scans data path.
"""
from __future__ import annotations

import html
import io
import re as _re
import json
import os
import re
import tempfile
import time
import urllib.parse
from pathlib import Path

import numpy as np
import supybot.conf as conf
import supybot.httpserver as httpserver
import supybot.ircmsgs as ircmsgs
from supybot.test import ChannelHTTPPluginTestCase, ChannelPluginTestCase, TestRequestHandler

from shildml import artifact, features

from . import controls
from .auth import hash_password


def _write_dummy_model(path, bias_toward: str = "allow"):
    """A tiny hand-built model that always predicts `bias_toward`, so
    WebPanelWithShildTestCase below doesn't depend on a real trained
    artifact. Deliberately a LOCAL copy of
    plugins/Shild/test.py's `_write_dummy_model` rather than an import
    from it -- `from Shild.test import ...` at this module's top level
    bit us for real: plugins/WebPanel/__init__.py's `from . import test`
    (guarded by world.testing) runs the first time ANYTHING imports the
    WebPanel package, which can happen during supybot-test's plugin
    discovery before Shild has been imported at all, however that
    particular test run happens to enumerate --plugins-dir -- producing
    a `ModuleNotFoundError: No module named 'Shild'` that only showed up
    on some invocations, not others. shildml (unlike Shild the plugin
    package) is pip-installed and always importable regardless of any
    plugin-loading order, so this has no equivalent failure mode.
    """
    n_actions = len(features.ACTIONS)
    idx = features.ACTION_IDX[bias_toward]
    margin = 10.0
    layer_spec = [
        {"w": np.zeros((64, features.N_FEATURES), dtype="float32"),
         "b": np.zeros(64, dtype="float32"), "act": "relu"},
        {"w": np.zeros((32, 64), dtype="float32"),
         "b": np.zeros(32, dtype="float32"), "act": "relu"},
        {"w": np.zeros((n_actions, 32), dtype="float32"),
         "b": np.array([margin if i == idx else -margin for i in range(n_actions)],
                        dtype="float32"),
         "act": None},
    ]
    artifact.save(path, layer_spec, {
        "trained_at": "test", "train_rows": 0, "label_distribution": {},
        "split_strategy": "none", "val_metrics": {},
    })

TEST_USER = "testuser"
TEST_PASS = "testpass"


class _AddressedTestRequestHandler(TestRequestHandler):
    """supybot.test's own TestRequestHandler never sets client_address
    (its __init__ skips BaseHTTPRequestHandler.__init__ entirely), so
    handler.address_string() -- which WebPanelCallback needs for lockout
    accounting -- raises AttributeError under this test harness. This is
    purely a test-harness gap; the real server always has a real
    client_address supplied by socketserver. Default IP is fixed so
    lockout tests are deterministic across calls within one test.
    """

    def __init__(self, rfile, wfile, client_address=("127.0.0.1", 12345)):
        self.client_address = client_address
        super().__init__(rfile, wfile)


def _raw(method: str, url: str, headers: dict | None = None, body: bytes = b"",
         client_address=("127.0.0.1", 12345)):
    """The shared core both _raw_request and _raw_post_request (below)
    build on -- builds a raw HTTP/1.0 request directly (headers +
    optional body) and drives it through TestRequestHandler, since
    supybot.test.HTTPPluginTestCase.request() has no way to attach
    custom headers (Cookie, Host) OR a body at all. Returns
    (status, body_bytes)."""
    status, body_out, _headers = _exchange(
        method, url, headers=headers, body=body, client_address=client_address)
    return status, body_out


def _exchange(method: str, url: str, headers: dict | None = None, body: bytes = b"",
              client_address=("127.0.0.1", 12345)):
    """_raw plus the response headers. TestRequestHandler replaces
    end_headers, so send_header's lines are never flushed and are still in
    the handler's own buffer."""
    headers = headers or {}
    lines = [f"{method} {url} HTTP/1.0"]
    for name, value in headers.items():
        lines.append(f"{name}: {value}")
    lines.append("")
    raw = ("\r\n".join(lines) + "\r\n").encode("utf-8") + body
    rfile = io.BytesIO(raw)
    wfile = io.BytesIO()
    handler = _AddressedTestRequestHandler(rfile, wfile, client_address=client_address)
    wfile.seek(0)
    sent = {}
    for line in getattr(handler, "_headers_buffer", []):
        name, sep, value = line.decode("latin-1").strip().partition(": ")
        if sep:
            sent[name] = value
    return handler._response, wfile.read(), sent


def _raw_request(method: str, url: str, headers: dict | None = None,
                  client_address=("127.0.0.1", 12345)):
    """Unchanged signature and behavior (2026-08-24: now a thin wrapper
    over the shared _raw core, extracted so _raw_post_request below can
    reuse it) -- every pre-existing caller of this function is untouched,
    which is itself the proof the extraction didn't change GET/HEAD
    request behavior."""
    return _raw(method, url, headers=headers, client_address=client_address)


def _raw_post_request(url: str, form: "dict[str, str] | None" = None,
                       headers: "dict | None" = None, body: "bytes | None" = None,
                       content_type: "str | None" = "application/x-www-form-urlencoded",
                       client_address=("127.0.0.1", 12345)):
    """POST counterpart to _raw_request (2026-08-24) -- the original
    helper had NO way to send a request body at all, so every
    pre-existing POST test only ever exercised the bare-405 no-body
    path. `form` is url-encoded automatically into the body; pass `body`
    directly instead (with a different `content_type`, e.g.
    "application/json") to exercise the 415-unsupported-Content-Type
    path, or `content_type=None` to omit the header entirely (exercises
    httpserver.py's own "no Content-Type -> assume urlencoded" default).
    """
    if body is None:
        body = urllib.parse.urlencode(form or {}).encode("utf-8")
    headers = dict(headers or {})
    if content_type is not None:
        headers.setdefault("Content-Type", content_type)
    headers.setdefault("Content-Length", str(len(body)))
    return _raw("POST", url, headers=headers, body=body, client_address=client_address)


_CSRF_TOKEN_RE = re.compile(rb'name="csrf" value="([^"]*)"')


def _extract_csrf_token(body: bytes) -> str:
    """Pulls the real, rendered CSRF token out of a GET response body --
    used by the round-trip tests that prove render.csrf_field and
    csrf.TokenSigner.verify actually agree with each other, not just
    individually. Un-escapes the HTML entity encoding render.escape()
    applies (harmless for the token's own alphanumeric+dot shape today,
    but correct regardless).

    The header's Log out form is skipped: it has a token of its own scope
    on every page (see _extract_logout_token)."""
    body = _LOGOUT_FORM_RE.sub(b"", body)
    m = _CSRF_TOKEN_RE.search(body)
    assert m is not None, f"no CSRF token found in response body: {body[:500]!r}"
    return html.unescape(m.group(1).decode("utf-8"))


_LOGOUT_FORM_RE = re.compile(rb'<form class="logout".*?</form>', re.DOTALL)


def _extract_logout_token(body: bytes) -> str:
    form = _LOGOUT_FORM_RE.search(body)
    assert form is not None, "no Log out form on this page"
    return html.unescape(_CSRF_TOKEN_RE.search(form.group(0)).group(1).decode("utf-8"))


DEFAULT_HEADERS = {"Host": "127.0.0.1:8080"}
ORIGIN_HEADERS = dict(DEFAULT_HEADERS, Origin="http://127.0.0.1:8080")


def _login(username: str = TEST_USER, password: str = TEST_PASS,
           headers: dict | None = None, token: str | None = None,
           client_address=("127.0.0.1", 12345)):
    """The real login round trip: GET the form, POST it back.
    Returns (status, body, response_headers)."""
    if token is None:
        _status, page = _raw("GET", "/panel/login", DEFAULT_HEADERS,
                             client_address=client_address)
        token = _extract_csrf_token(page)
    body = urllib.parse.urlencode(
        {"username": username, "password": password, "csrf": token}).encode()
    headers = dict(ORIGIN_HEADERS if headers is None else headers)
    headers["Content-Type"] = "application/x-www-form-urlencoded"
    headers["Content-Length"] = str(len(body))
    return _exchange("POST", "/panel/login", headers=headers, body=body,
                     client_address=client_address)


def _cookie_of(sent: dict) -> str:
    """'name=token' out of a Set-Cookie response header."""
    return sent["Set-Cookie"].split(";")[0]


class _LoggedIn:
    """Logs in once per test, on first use. Also keeps the audit log, which
    every login writes to, inside the test's own tmpdir."""

    def _isolate_audit(self):
        self._orig_audit = conf.supybot.plugins.WebPanel.auditPath()
        conf.supybot.plugins.WebPanel.auditPath.setValue(
            str(Path(self._tmpdir) / "default_audit.jsonl"))

    def _restore_audit(self):
        conf.supybot.plugins.WebPanel.auditPath.setValue(self._orig_audit)

    def _auth_headers(self, extra=None):
        if getattr(self, "_cookie", None) is None:
            status, _body, sent = _login()
            self.assertEqual(status, 303)
            self._cookie = _cookie_of(sent)
        headers = dict(DEFAULT_HEADERS, Cookie=self._cookie)
        headers.update(extra or {})
        return headers


class WebPanelHTTPTestCase(_LoggedIn, ChannelHTTPPluginTestCase):
    plugins = ("WebPanel",)
    config = {
        "servers.http.keepAlive": True,
        "plugins.WebPanel.enable": False,
        # Low iteration count elsewhere (see setUp's stored hash) keeps
        # this suite fast; lockout tuned tight so the lockout test
        # doesn't need many requests.
        "plugins.WebPanel.maxAuthFailures": 3,
        "plugins.WebPanel.authLockoutSecs": 60,
        "plugins.WebPanel.partedRetentionDays": 7,
    }

    def setUp(self):
        self._tmpdir = tempfile.mkdtemp()
        secrets_path = Path(self._tmpdir) / "secrets.json"
        secrets_path.write_text(json.dumps({
            "web_panel_user": TEST_USER,
            # Low iteration count -- this is a test fixture, not a real
            # deployment, and 600k iterations x dozens of test requests
            # would make the suite noticeably slow for no benefit.
            "web_panel_password_hash": hash_password(TEST_PASS, iterations=100),
        }))
        conf.supybot.plugins.WebPanel.secretsPath.setValue(str(secrets_path))
        conf.supybot.plugins.WebPanel.allowedHosts.setValue(
            ["127.0.0.1:8080", "localhost:8080"])

        self._log_dir = Path(self._tmpdir) / "logs"
        (self._log_dir / "libera" / "#windrop").mkdir(parents=True)
        (self._log_dir / "libera" / "#windrop" / "#windrop.log").write_text(
            "line one\nline two\nline three\n")
        conf.supybot.plugins.WebPanel.channelLogDir.setValue(str(self._log_dir))
        # Never the real runtime/webpanel_parted.json -- each test gets
        # its own empty, isolated tracking file.
        conf.supybot.plugins.WebPanel.partedStatePath.setValue(
            str(Path(self._tmpdir) / "webpanel_parted.json"))

        self._report_dir = Path(self._tmpdir) / "daily_analysis"
        conf.supybot.plugins.WebPanel.reportDir.setValue(str(self._report_dir))

        # WebPanel.shadowDataPath defaults to "" ("derive from Shild's own
        # shadowDataPath") for every test below that doesn't explicitly
        # override it -- and Shild isn't loaded in this class, so nothing
        # else ever points Shild.shadowDataPath anywhere. Its registered
        # default (plugins/Shild/config.py) is the RELATIVE path
        # "data/shadow_decisions.jsonl", which resolves against the
        # process cwd -- exactly the real, live production file when
        # supybot-test is run from the repo root the normal way. Found
        # 2026-08-09 as a real hang, not just a theoretical leak: with the
        # live bot actually running and appending to that file every few
        # seconds, /panel/stats's background SummaryCache never sees the
        # file settle and recomputes forever. Point it at a path under
        # this test's own isolated tmpdir (fine that it doesn't exist --
        # that's exactly what test_stats_summary_not_computed_yet_is_not_an_error
        # below is asserting stays a clean 200) and restore the real
        # default afterward, same "don't leak into a later class in the
        # same process" reasoning as the WebPanel.shadowDataPath reset below.
        self._orig_shild_shadow_data_path = conf.supybot.plugins.Shild.shadowDataPath()
        conf.supybot.plugins.Shild.shadowDataPath.setValue(
            str(Path(self._tmpdir) / "data" / "shadow_decisions.jsonl"))

        self._isolate_audit()
        super(ChannelHTTPPluginTestCase, self).setUp()
        httpserver.startServer()

    def tearDown(self):
        httpserver.stopServer()
        # A few tests below set plugins.WebPanel.shadowDataPath directly
        # via conf...setValue() (not through this class's `config` dict,
        # which is all PluginTestCase's own restore machinery tracks) --
        # reset it here so it can't leak into a later test/class in the
        # same process. Same class of bug as the logTailLines leak fixed
        # in test_log_tail_n_param_clamped; this one is class-wide since
        # three separate tests touch it.
        conf.supybot.plugins.WebPanel.shadowDataPath.setValue("")
        conf.supybot.plugins.Shild.shadowDataPath.setValue(
            self._orig_shild_shadow_data_path)
        self._restore_audit()
        super(ChannelHTTPPluginTestCase, self).tearDown()

    # ---- hook/unhook via the enable toggle ----

    def test_disabled_by_default_is_404(self):
        # Not hooked at all -- httpserver's own Supy404, proves the
        # plugin didn't hook on load since config defaults enable=False.
        status, _body = _raw_request("GET", "/panel/health", DEFAULT_HEADERS)
        self.assertEqual(status, 404)

    def test_enable_toggle_hooks_and_unhooks_live(self):
        status, _ = _raw_request("GET", "/panel/health", DEFAULT_HEADERS)
        self.assertEqual(status, 404)

        self.assertNotError("config plugins.WebPanel.enable True")
        status, _ = _raw_request("GET", "/panel/health", DEFAULT_HEADERS)
        # Hooked now -- the session gate redirects to the login page.
        self.assertEqual(status, 303)

        self.assertNotError("config plugins.WebPanel.enable False")
        status, _ = _raw_request("GET", "/panel/health", DEFAULT_HEADERS)
        self.assertEqual(status, 404)

    # ---- auth gate ----

    def test_no_session_redirects_to_login(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        basic = "Basic dGVzdHVzZXI6dGVzdHBhc3M="  # the old header login
        for path in ("/panel", "/panel/", "/panel/health", "/panel/logs",
                     "/panel/log/libera/%23windrop", "/panel/report",
                     "/panel/scans", "/panel/history", "/panel/audit",
                     "/panel/stats", "/panel/gate", "/panel/devin", "/panel/commands",
                     "/panel/controls", "/panel/controls/terms",
                     "/panel/controls/hostbans", "/panel/settings",
                     "/panel/live", "/panel/live/decisions", "/panel/nosuch"):
            for headers in (DEFAULT_HEADERS,
                            dict(DEFAULT_HEADERS, Authorization=basic),
                            dict(DEFAULT_HEADERS, Cookie="shildpanel=made-up")):
                status, body, sent = _exchange("GET", path, headers)
                self.assertEqual(status, 303, path)
                self.assertEqual(sent["Location"], "/panel/login", path)
                self.assertNotIn(b"line one", body)

    def test_login_page_and_style_need_no_session(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        status, body = _raw_request("GET", "/panel/login", DEFAULT_HEADERS)
        self.assertEqual(status, 200)
        self.assertIn(b'action="/panel/login"', body)
        self.assertIn(b'type="password"', body)
        self.assertNotIn(b"/panel/logout", body)
        self.assertNotIn(b"<script", body)
        self.assertNotIn(b"style=", body)
        status, body = _raw_request("GET", "/panel/style.css", DEFAULT_HEADERS)
        self.assertEqual(status, 200)
        self.assertIn(b"form.logout", body)
        status, _ = _raw_request("GET", "/panel/login", {"Host": "evil.example.com"})
        self.assertEqual(status, 400)

    def test_login_sets_a_fresh_protected_cookie(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        status, _body, sent = _login()
        self.assertEqual(status, 303)
        self.assertEqual(sent["Location"], "/panel/")
        for attr in ("HttpOnly", "SameSite=Strict", "Path=/panel"):
            self.assertIn(attr, sent["Set-Cookie"])
        self.assertNotIn("Secure", sent["Set-Cookie"])
        first = _cookie_of(sent)
        # Logging in again with a cookie: a new token, and the old one dies.
        status, _body, sent = _login(headers=dict(ORIGIN_HEADERS, Cookie=first))
        second = _cookie_of(sent)
        self.assertNotEqual(first, second)
        status, _ = _raw_request(
            "GET", "/panel/health", dict(DEFAULT_HEADERS, Cookie=first))
        self.assertEqual(status, 303)
        status, body = _raw_request(
            "GET", "/panel/health", dict(DEFAULT_HEADERS, Cookie=second))
        self.assertEqual((status, body.strip()), (200, b"ok"))

    def test_devin_tab_shows_status_without_running_devin(self):
        from unittest import mock
        self.assertNotError("config plugins.WebPanel.enable True")
        from WebPanel import http as webpanel_http
        with mock.patch.object(webpanel_http._DEVIN_STATUS, "get",
                               return_value=(False, "not logged in")):
            status, body = _raw_request("GET", "/panel/devin", self._auth_headers())
        self.assertEqual(status, 200)
        self.assertIn(b"Devin is offline: not logged in", body)
        self.assertIn(b'<a href="/panel/devin" aria-current="page">devin</a>', body)

    def test_menu_highlights_the_current_tab(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        for path, href in (("/panel/", b"/panel/"), ("/panel/audit?days=7", b"/panel/audit"),
                           ("/panel/live/decisions", b"/panel/live")):
            status, body = _raw_request("GET", path, self._auth_headers())
            self.assertEqual(status, 200, path)
            self.assertEqual(body.count(b'aria-current="page"'), 1, path)
            self.assertIn(b'<a href="' + href + b'" aria-current="page">', body, path)

    def test_overview_has_devin_section(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        status, body = _raw_request("GET", "/panel/", self._auth_headers())
        self.assertEqual(status, 200)
        self.assertIn(b"<h2>Devin, last 5</h2>", body)

    def test_every_page_has_a_logout_button(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        for path in ("/panel/", "/panel/logs", "/panel/audit", "/panel/controls",
                     "/panel/settings", "/panel/live/decisions"):
            status, body = _raw_request("GET", path, self._auth_headers())
            self.assertEqual(status, 200, path)
            self.assertEqual(body.count(b'action="/panel/logout"'), 1, path)

    def test_logout_ends_the_session_on_the_server(self):
        # writeEnabled is off in this class: logout must work anyway.
        self.assertNotError("config plugins.WebPanel.enable True")
        headers = self._auth_headers({"Origin": "http://127.0.0.1:8080"})
        _status, page = _raw_request("GET", "/panel/", headers)
        token = _extract_logout_token(page)

        # Cross-site and forged attempts leave the session alone.
        status, _ = _raw_post_request(
            "/panel/logout", form={"csrf": token},
            headers=self._auth_headers({"Origin": "http://evil.example"}))
        self.assertEqual(status, 403)
        status, _ = _raw_post_request(
            "/panel/logout", form={"csrf": token}, headers=self._auth_headers())
        self.assertEqual(status, 403)
        status, _ = _raw_post_request(
            "/panel/logout", form={"csrf": "garbage"}, headers=headers)
        self.assertEqual(status, 303)
        status, _ = _raw_request("GET", "/panel/health", headers)
        self.assertEqual(status, 200)

        body = urllib.parse.urlencode({"csrf": token}).encode()
        status, _body, sent = _exchange("POST", "/panel/logout", headers=dict(
            headers, **{"Content-Type": "application/x-www-form-urlencoded",
                        "Content-Length": str(len(body))}), body=body)
        self.assertEqual((status, sent["Location"]), (303, "/panel/login"))
        self.assertIn("Max-Age=0", sent["Set-Cookie"])
        # The same cookie, replayed, is dead.
        status, _ = _raw_request("GET", "/panel/health", headers)
        self.assertEqual(status, 303)

    def test_login_refuses_cross_site_and_forged_forms(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        for headers, token, expected in (
                (dict(DEFAULT_HEADERS, Origin="http://evil.example"), None, 403),
                (DEFAULT_HEADERS, None, 403),
                (dict(ORIGIN_HEADERS, Host="evil.example.com"), None, 400),
                (ORIGIN_HEADERS, "garbage", 303)):
            status, _body, sent = _login(headers=headers, token=token)
            self.assertEqual(status, expected)
            self.assertNotIn("Set-Cookie", sent)
        status, _ = _raw_post_request(
            "/panel/login", body=b"{}", content_type="application/json",
            headers=ORIGIN_HEADERS)
        self.assertEqual(status, 415)

    def test_wrong_password_or_user_401_without_cookie(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        for user, password in ((TEST_USER, "wrongpass"), ("ghost", TEST_PASS),
                               (TEST_USER, "")):
            status, body, sent = _login(user, password)
            self.assertEqual(status, 401)
            self.assertNotIn("Set-Cookie", sent)
            self.assertIn(b"Wrong user name or password.", body)

    def test_lockout_after_repeated_failures(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        # maxAuthFailures is 3 (see class config above).
        for _ in range(3):
            status, _body, _sent = _login(password="wrongpass")
            self.assertEqual(status, 401)
        # Even the CORRECT password is rejected while locked out.
        status, _body, sent = _login()
        self.assertEqual(status, 429)
        self.assertIn("Retry-After", sent)
        self.assertNotIn("Set-Cookie", sent)

    def test_non_ascii_password_logs_in(self):
        password = "pässwörd €&=+ 密码"
        path = Path(self._tmpdir) / "secrets_utf8.json"
        path.write_text(json.dumps({
            "web_panel_user": TEST_USER,
            "web_panel_password_hash": hash_password(password, iterations=100)}))
        conf.supybot.plugins.WebPanel.secretsPath.setValue(str(path))
        self.assertNotError("config plugins.WebPanel.enable True")
        status, _body, sent = _login(password=password)
        self.assertEqual(status, 303)
        self.assertIn("Set-Cookie", sent)

    def test_password_change_ends_sessions(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        headers = self._auth_headers()
        path = Path(conf.supybot.plugins.WebPanel.secretsPath())
        path.write_text(json.dumps({
            "web_panel_user": TEST_USER,
            "web_panel_password_hash": hash_password("changed", iterations=100)}))
        later = time.time() + 5
        os.utime(path, (later, later))
        status, _ = _raw_request("GET", "/panel/health", headers)
        self.assertEqual(status, 303)

    def test_logins_and_failures_are_audited_without_secrets(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        _login(password="wrong-secret")
        _login(username="typed-a-secret-here", password="x")
        headers = self._auth_headers({"Origin": "http://127.0.0.1:8080"})
        _status, page = _raw_request("GET", "/panel/", headers)
        _raw_post_request("/panel/logout",
                          form={"csrf": _extract_logout_token(page)}, headers=headers)
        text = (Path(self._tmpdir) / "default_audit.jsonl").read_text()
        rows = [json.loads(line) for line in text.splitlines()]
        self.assertEqual(
            [(r["action"], r["actor"]) for r in rows],
            [("login_failed", TEST_USER), ("login_failed", "?"),
             ("login", TEST_USER), ("logout", TEST_USER)])
        for secret in ("wrong-secret", "typed-a-secret-here", TEST_PASS,
                       self._cookie.split("=", 1)[1]):
            self.assertNotIn(secret, text)

    def test_bad_host_header_400(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        headers = self._auth_headers({"Host": "evil.example.com"})
        status, _ = _raw_request("GET", "/panel/health", headers)
        self.assertEqual(status, 400)

    def test_missing_host_header_400(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        headers = self._auth_headers()
        del headers["Host"]
        status, _ = _raw_request("GET", "/panel/health", headers)
        self.assertEqual(status, 400)

    def test_no_credentials_configured_returns_503(self):
        # Blank out the secrets file entirely -- the fail-closed path.
        conf.supybot.plugins.WebPanel.secretsPath.setValue(
            str(Path(self._tmpdir) / "does-not-exist.json"))
        self.assertNotError("config plugins.WebPanel.enable True")
        for path in ("/panel/health", "/panel/login"):
            status, _ = _raw_request("GET", path, DEFAULT_HEADERS)
            self.assertEqual(status, 503)

    # ---- routing ----

    def test_post_is_403_when_writing_is_disabled(self):
        # 2026-08-24: writeEnabled defaults False (this class's config
        # dict doesn't override it, matching a real fresh deployment) --
        # ANY POST now gets a hard 403 before even the route is matched,
        # not the old blanket 405 (writeEnabled is checked first, "so a
        # disabled panel is a hard wall regardless of anything else" --
        # see http.py's _dispatch_post docstring). See
        # WebPanelWriteTestCase's test_unallowlisted_post_path_is_405 for
        # the 405-when-enabled-but-unknown-route case this superseded.
        self.assertNotError("config plugins.WebPanel.enable True")
        headers = self._auth_headers()
        status, _ = _raw_request("POST", "/panel/health", headers)
        self.assertEqual(status, 403)

    def test_bare_panel_redirects(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        headers = self._auth_headers()
        status, _ = _raw_request("GET", "/panel", headers)
        self.assertEqual(status, 301)

    def test_unknown_authenticated_path_404(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        headers = self._auth_headers()
        status, _ = _raw_request("GET", "/panel/nosuchpage", headers)
        self.assertEqual(status, 404)

    # ---- shild not loaded still works ----

    def test_health_ok_without_shild_loaded(self):
        # plugins=("WebPanel",) above already means Shild is never loaded
        # in this suite -- this test exists to name that guarantee
        # explicitly rather than leave it implicit.
        self.assertNotError("config plugins.WebPanel.enable True")
        headers = self._auth_headers()
        status, _ = _raw_request("GET", "/panel/health", headers)
        self.assertEqual(status, 200)

    # ---- file-backed pages: logs ----

    def test_logs_index_lists_enumerated_channel(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        status, body = _raw_request("GET", "/panel/logs", self._auth_headers())
        self.assertEqual(status, 200)
        self.assertIn(b"libera", body)
        self.assertIn(b"#windrop", body)

    def test_logs_index_requires_auth(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        status, _ = _raw_request("GET", "/panel/logs", DEFAULT_HEADERS)
        self.assertEqual(status, 303)

    def test_log_tail_returns_lines(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        status, body = _raw_request(
            "GET", "/panel/log/libera/%23windrop", self._auth_headers())
        self.assertEqual(status, 200)
        self.assertIn(b"line one", body)
        self.assertIn(b"line three", body)

    def test_log_tail_unknown_channel_404(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        status, _ = _raw_request(
            "GET", "/panel/log/libera/%23nosuchchannel", self._auth_headers())
        self.assertEqual(status, 404)

    def test_log_tail_path_traversal_dotdot_404(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        # ".." as the network segment -- must never escape channelLogDir.
        status, body = _raw_request(
            "GET", "/panel/log/../%23windrop", self._auth_headers())
        self.assertEqual(status, 404)

    def test_log_tail_path_traversal_encoded_404(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        # A literal %2e%2e%2f embedded in a segment decodes to "../" --
        # since we split on "/" BEFORE unquoting, this can only ever be
        # looked up as a literal (and unknown) key, never interpreted as
        # a path separator. Must 404, never 200/500.
        status, body = _raw_request(
            "GET", "/panel/log/x/%2e%2e%2fetc%2fpasswd", self._auth_headers())
        self.assertEqual(status, 404)

    def test_log_tail_embedded_slash_via_double_encoding_404(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        # %2F decodes to "/" -- if unquoting happened before splitting,
        # this would smuggle in an extra path segment. It must not.
        status, _ = _raw_request(
            "GET", "/panel/log/libera/%23wind%2f..%2f..%2fetc%2fpasswd",
            self._auth_headers())
        self.assertEqual(status, 404)

    def test_log_tail_n_param_clamped(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        # Set via the registry directly (not "config ..." over IRC) and
        # restored in finally -- an IRC-issued @config change isn't
        # tracked by PluginTestCase's own config-restore machinery (that
        # only restores values set through this class's `config` dict at
        # setUp), so leaving it set would leak into every later test in
        # this file that shares the same process-wide registry value.
        original = conf.supybot.plugins.WebPanel.logTailLines()
        conf.supybot.plugins.WebPanel.logTailLines.setValue(2)
        try:
            status, body = _raw_request(
                "GET", "/panel/log/libera/%23windrop?n=999", self._auth_headers())
        finally:
            conf.supybot.plugins.WebPanel.logTailLines.setValue(original)
        self.assertEqual(status, 200)
        # Clamped to logTailLines=2 -- "line one" (the oldest of 3) must
        # have been dropped.
        self.assertNotIn(b"line one", body)
        self.assertIn(b"line three", body)

    def test_log_tail_escapes_script_content(self):
        (self._log_dir / "libera" / "#windrop" / "#windrop.log").write_text(
            "<script>alert(1)</script>\n")
        status, body = self._enable_and_get(
            "/panel/log/libera/%23windrop")
        self.assertEqual(status, 200)
        self.assertNotIn(b"<script>alert(1)</script>", body)

    def _enable_and_get(self, path):
        self.assertNotError("config plugins.WebPanel.enable True")
        return _raw_request("GET", path, self._auth_headers())

    # ---- file-backed pages: report ----

    def test_report_no_directory_yet_200_with_message(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        status, body = _raw_request("GET", "/panel/report", self._auth_headers())
        self.assertEqual(status, 200)
        self.assertIn(b"No reports", body)

    def test_report_latest_returned(self):
        self._report_dir.mkdir(parents=True)
        (self._report_dir / "2026-08-05-report.md").write_text("older report")
        (self._report_dir / "2026-08-06-report.md").write_text("newest report")
        status, body = self._enable_and_get("/panel/report")
        self.assertEqual(status, 200)
        self.assertIn(b"newest report", body)
        self.assertNotIn(b"older report", body)

    def test_report_specific_date(self):
        self._report_dir.mkdir(parents=True)
        (self._report_dir / "2026-08-05-report.md").write_text("older report")
        (self._report_dir / "2026-08-06-report.md").write_text("newest report")
        status, body = self._enable_and_get("/panel/report?date=2026-08-05")
        self.assertEqual(status, 200)
        self.assertIn(b"older report", body)

    def test_report_invalid_date_404(self):
        self._report_dir.mkdir(parents=True)
        status, _ = self._enable_and_get("/panel/report?date=not-a-date")
        self.assertEqual(status, 404)

    def test_report_date_path_traversal_404(self):
        self._report_dir.mkdir(parents=True)
        status, _ = self._enable_and_get(
            "/panel/report?date=..%2f..%2f..%2fetc%2fpasswd")
        self.assertEqual(status, 404)

    def test_report_includes_summary_json(self):
        self._report_dir.mkdir(parents=True)
        (self._report_dir / "2026-08-06-report.md").write_text("the report body")
        (self._report_dir / "2026-08-06-summary.json").write_text(
            '{"total_rows": 42}')
        status, body = self._enable_and_get("/panel/report")
        self.assertEqual(status, 200)
        self.assertIn(b"the report body", body)
        self.assertIn(b"<h3>42</h3><p>Decisions</p>", body)
        self.assertIn(b"Numbers for this report", body)

    # ---- Shild-backed pages: graceful degradation when Shild isn't loaded ----

    def test_overview_without_shild_shows_notice_not_error(self):
        status, body = self._enable_and_get("/panel/")
        self.assertEqual(status, 200)
        self.assertIn(b"not loaded", body)

    def test_scans_without_shild_still_works_from_disk(self):
        # /panel/scans reads shadow_decisions.jsonl directly -- it must
        # work even with Shild unloaded, same as the logs/report pages.
        data_path = Path(self._tmpdir) / "shadow.jsonl"
        data_path.write_text(json.dumps({
            "ts": 1700000000.0, "network": "libera", "channel": "#windrop",
            "nick": "alice", "host": "1.2.3.4",
            "fused": {"action": "allow", "confidence": 0.9, "source": "classifier"},
        }) + "\n")
        conf.supybot.plugins.WebPanel.shadowDataPath.setValue(str(data_path))
        status, body = self._enable_and_get("/panel/scans")
        self.assertEqual(status, 200)
        self.assertIn(b"alice", body)

    def test_scans_empty_shows_placeholder(self):
        conf.supybot.plugins.WebPanel.shadowDataPath.setValue(
            str(Path(self._tmpdir) / "does-not-exist.jsonl"))
        status, body = self._enable_and_get("/panel/scans")
        self.assertEqual(status, 200)
        self.assertIn(b"No shadow-mode decisions", body)

    def test_scans_escapes_malicious_nick(self):
        data_path = Path(self._tmpdir) / "shadow.jsonl"
        data_path.write_text(json.dumps({
            "ts": 1700000000.0, "network": "libera", "channel": "#windrop",
            "nick": "<script>alert(1)</script>", "host": "1.2.3.4",
            "fused": {"action": "warn", "confidence": 0.5, "source": "classifier"},
        }) + "\n")
        conf.supybot.plugins.WebPanel.shadowDataPath.setValue(str(data_path))
        status, body = self._enable_and_get("/panel/scans")
        self.assertEqual(status, 200)
        self.assertNotIn(b"<script>alert(1)</script>", body)

    def test_history_page_shows_real_actions_and_filters(self):
        # /panel/history reads four JSONL logs (see history.py's module
        # docstring). Point every one at this test's tmpdir -- the
        # registered defaults are relative "data/..." paths that would
        # resolve to the REAL repo data/ directory under supybot-test's
        # cwd, which this suite must never touch.
        now = time.time()
        sg_path = Path(self._tmpdir) / "spamguard_actions.jsonl"
        enf_path = Path(self._tmpdir) / "enforcement_actions.jsonl"
        sil_path = Path(self._tmpdir) / "silence_actions.jsonl"
        shadow_path = Path(self._tmpdir) / "history_shadow.jsonl"

        sg_path.write_text("\n".join([
            json.dumps({
                "source": "limnoria-spamguard", "ts": now - 10,
                "network": "libera", "channel": "#windrop",
                "target": {"nick": "spammerdude", "ident": "~x",
                           "host": "203.0.113.9"},
                "field": "word", "term": '"><script>alert(1)</script>',
                "term_id": 7, "outcome": "enforced", "via": "native",
            }),
            json.dumps({
                "source": "limnoria-spamguard", "ts": now - 20,
                "network": "libera", "channel": "#windrop",
                "target": {"nick": "wouldbe", "ident": "~x",
                           "host": "203.0.113.10"},
                "field": "word", "term": "viagra", "term_id": 8,
                "outcome": "killswitch", "via": "native",
            }),
            "{torn partial line",  # malformed -- must be skipped, not fatal
        ]) + "\n")
        enf_path.write_text(json.dumps({
            "source": "limnoria-shild-enforcement", "id": 42, "ts": now - 5,
            "network": "libera", "channel": "#windrop",
            "target": {"nick": "shildban", "ident": "~x",
                       "host": "198.51.100.4"},
            "ban_mask": "*!*@198.51.100.4",
            "reason": "SHILD: 198.51.100.4 proxy (score: 0.9) [ID: 42]",
            "duration_secs": 3600, "unban_at": now + 3600, "via": "native",
            "fused_decision": {"action": "ban", "confidence": 0.9,
                               "source": "classifier", "reason": "proxy"},
        }) + "\n")
        sil_path.write_text("")
        shadow_path.write_text("\n".join([
            # The shadow decision behind the enforcement record above --
            # same host, ~same instant -- must be deduped away, not shown
            # as a second "would ban" row.
            json.dumps({
                "source": "limnoria-shadow", "ts": now - 5.2,
                "network": "libera", "channel": "#windrop",
                "event_type": "join", "nick": "shildban",
                "ident": "~x", "host": "198.51.100.4", "account": None,
                "fused": {"action": "ban", "confidence": 0.9,
                          "source": "classifier", "reason": "proxy"},
                "would_have_acted": True, "label_quality": "ok",
            }),
            # A warn decision with NO matching action record -- only
            # visible with include=1.
            json.dumps({
                "source": "limnoria-shadow", "ts": now - 30,
                "network": "libera", "channel": "#windrop",
                "event_type": "join", "nick": "warned", "ident": "~x",
                "host": "198.51.100.55", "account": None,
                "fused": {"action": "warn", "confidence": 0.7,
                          "source": "classifier", "reason": "suspicious"},
                "would_have_acted": True, "label_quality": "ok",
            }),
        ]) + "\n")

        orig_sg_log = conf.supybot.plugins.SpamGuard.logPath()
        orig_enf_log = conf.supybot.plugins.Shild.enforcementLogPath()
        orig_sil_log = conf.supybot.plugins.Shild.silenceLogPath()
        conf.supybot.plugins.SpamGuard.logPath.setValue(str(sg_path))
        conf.supybot.plugins.Shild.enforcementLogPath.setValue(str(enf_path))
        conf.supybot.plugins.Shild.silenceLogPath.setValue(str(sil_path))
        # shadowDataPath is a WebPanel value -- tearDown already resets
        # it to "" for this class.
        conf.supybot.plugins.WebPanel.shadowDataPath.setValue(str(shadow_path))
        try:
            status, body = self._enable_and_get("/panel/history")
            self.assertEqual(status, 200)
            # Real actions from both plugins, newest first.
            self.assertIn(b"spammerdude", body)
            self.assertIn(b"shildban", body)
            self.assertIn(b"kban", body)
            # The killswitch non-action and the unmatched warn decision
            # are hidden by default.
            self.assertNotIn(b"wouldbe", body)
            self.assertNotIn(b"warned", body)
            # Hostile term text is escaped, never raw markup.
            self.assertNotIn(b"<script>", body)
            self.assertIn(b"matched", body)

            # include=1 reveals the non-actions, still deduped.
            status, body = self._enable_and_get("/panel/history?include=1")
            self.assertEqual(status, 200)
            self.assertIn(b"wouldbe", body)
            self.assertIn(b"warned", body)
            self.assertIn(b"killswitch", body)
            self.assertIn(b"would warn", body)
            # The deduped shadow row for the real kban must NOT appear
            # as a "would ban" -- and its host shows exactly twice (the
            # enforcement row's host column AND its reason detail), not
            # a third time from a duplicate shadow row.
            self.assertNotIn(b"would ban", body)
            self.assertEqual(body.count(b"198.51.100.4"), 2)

            # Plugin filter narrows to SpamGuard only.
            status, body = self._enable_and_get(
                "/panel/history?plugin=SpamGuard&include=1")
            self.assertEqual(status, 200)
            self.assertIn(b"spammerdude", body)
            self.assertNotIn(b"shildban", body)
            self.assertNotIn(b"warned", body)
        finally:
            conf.supybot.plugins.SpamGuard.logPath.setValue(orig_sg_log)
            conf.supybot.plugins.Shild.enforcementLogPath.setValue(orig_enf_log)
            conf.supybot.plugins.Shild.silenceLogPath.setValue(orig_sil_log)

    def test_history_page_empty_logs_is_clean_200(self):
        # Every source missing/empty -> a note, never an error page.
        empty = Path(self._tmpdir) / "empty.jsonl"
        empty.write_text("")
        orig_sg_log = conf.supybot.plugins.SpamGuard.logPath()
        orig_enf_log = conf.supybot.plugins.Shild.enforcementLogPath()
        orig_sil_log = conf.supybot.plugins.Shild.silenceLogPath()
        conf.supybot.plugins.SpamGuard.logPath.setValue(str(empty))
        conf.supybot.plugins.Shild.enforcementLogPath.setValue(str(empty))
        conf.supybot.plugins.Shild.silenceLogPath.setValue(str(empty))
        conf.supybot.plugins.WebPanel.shadowDataPath.setValue(
            str(Path(self._tmpdir) / "does-not-exist.jsonl"))
        try:
            status, body = self._enable_and_get("/panel/history")
            self.assertEqual(status, 200)
            self.assertIn(b"No matching entries", body)
        finally:
            conf.supybot.plugins.SpamGuard.logPath.setValue(orig_sg_log)
            conf.supybot.plugins.Shild.enforcementLogPath.setValue(orig_enf_log)
            conf.supybot.plugins.Shild.silenceLogPath.setValue(orig_sil_log)

    def test_audit_page_shows_panel_write_actions(self):
        # /panel/audit reads plugins.WebPanel.auditPath -- point it at
        # this test's tmpdir (the registered default is a RELATIVE
        # "data/..." path that would resolve to the real repo data/
        # under supybot-test's cwd, same hazard as the history test
        # above). auditPath is captured when the callback hooks, so it
        # must be set BEFORE _enable_and_get enables the plugin.
        audit_path = Path(self._tmpdir) / "webpanel_actions.jsonl"
        now = time.time()
        audit_path.write_text("\n".join([
            json.dumps({
                "ts": now - 10, "action": "killswitch_set",
                "actor": "admin", "client_ip": "10.0.0.5",
                "detail": {"key": "shild_kill_switch", "value": False},
            }),
            json.dumps({
                # 10 days old -- inside the default (all-time) view but
                # outside a ?days=7 window, so the days filter has
                # something real to exclude.
                "ts": now - 10 * 86400, "action": "term_added",
                "actor": '"><script>alert(1)</script>',
                "client_ip": "10.0.0.6",
                "detail": {"term": "viagra", "category": "word"},
            }),
            "{torn partial line",  # malformed -- skipped, not fatal
        ]) + "\n")
        orig_audit_path = conf.supybot.plugins.WebPanel.auditPath()
        conf.supybot.plugins.WebPanel.auditPath.setValue(str(audit_path))
        try:
            status, body = self._enable_and_get("/panel/audit")
            self.assertEqual(status, 200)
            # Both rows render (newest first: killswitch_set, then the
            # 10-day-old term_added).
            self.assertIn(b"killswitch_set", body)
            self.assertIn(b"term_added", body)
            self.assertIn(b"admin", body)
            self.assertIn(b"10.0.0.5", body)
            # detail renders as readable key=value pairs.
            self.assertIn(b"key=shild_kill_switch", body)
            self.assertIn(b"value=false", body)
            self.assertIn(b"term=viagra", body)
            self.assertIn(b"category=word", body)
            # Hostile actor text is escaped, never raw markup.
            self.assertNotIn(b"<script>", body)
            self.assertIn(b"matched", body)

            # Action names also appear as dropdown options, so assert on
            # row-unique content (the client IPs) instead.
            status, body = self._enable_and_get("/panel/audit?action=term_added")
            self.assertEqual(status, 200)
            self.assertIn(b"10.0.0.6", body)
            self.assertNotIn(b"10.0.0.5", body)
            self.assertIn(b"term=viagra", body)
            self.assertNotIn(b"key=shild_kill_switch", body)

            # Actor substring filter (case-insensitive).
            status, body = self._enable_and_get("/panel/audit?actor=ADMIN")
            self.assertEqual(status, 200)
            self.assertIn(b"10.0.0.5", body)
            self.assertNotIn(b"10.0.0.6", body)

            # Days window excludes the 10-day-old row but keeps the
            # seconds-old one.
            status, body = self._enable_and_get("/panel/audit?days=7")
            self.assertEqual(status, 200)
            self.assertIn(b"10.0.0.5", body)
            self.assertNotIn(b"10.0.0.6", body)

            # A filter combination matching nothing -> clean empty note.
            status, body = self._enable_and_get(
                "/panel/audit?action=term_added&days=7")
            self.assertEqual(status, 200)
            self.assertIn(b"No audit entries", body)
        finally:
            conf.supybot.plugins.WebPanel.auditPath.setValue(orig_audit_path)

    def test_audit_page_missing_log_is_clean_200(self):
        orig_audit_path = conf.supybot.plugins.WebPanel.auditPath()
        conf.supybot.plugins.WebPanel.auditPath.setValue(
            str(Path(self._tmpdir) / "does-not-exist.jsonl"))
        try:
            self.assertNotError("config plugins.WebPanel.enable True")
            headers = self._auth_headers()
            # Logging in wrote the file; take it away again.
            (Path(self._tmpdir) / "does-not-exist.jsonl").unlink()
            status, body = _raw_request("GET", "/panel/audit", headers)
            self.assertEqual(status, 200)
            self.assertIn(b"No audit entries", body)
        finally:
            conf.supybot.plugins.WebPanel.auditPath.setValue(orig_audit_path)

    # ---- stats/gate: graceful degradation with nothing loaded/no data ----

    def test_stats_without_channelstats_shows_notice(self):
        status, body = self._enable_and_get("/panel/stats")
        self.assertEqual(status, 200)
        self.assertIn(b"ChannelStats plugin is not loaded", body)

    def test_stats_summary_not_computed_yet_is_not_an_error(self):
        # SummaryCache's background thread may not have finished its
        # first pass yet -- the route must still be a clean 200, not a
        # crash or a 5xx.
        status, body = self._enable_and_get("/panel/stats")
        self.assertEqual(status, 200)

    def test_gate_not_computed_yet_is_not_an_error(self):
        status, body = self._enable_and_get("/panel/gate")
        self.assertEqual(status, 200)

    # ---- commands ----

    def test_commands_lists_public_plugin_but_not_private_ones(self):
        status, body = self._enable_and_get("/panel/commands")
        self.assertEqual(status, 200)
        # WebPanel itself is loaded and NOT marked non-public in this
        # test fixture (only bootstrap_runtime.py sets that live) -- it
        # should appear. Real owner-only plugins aren't loaded in this
        # minimal fixture, so this mainly pins "the route doesn't crash
        # and does filter by the `public` registry value" -- the
        # positive "definitely excludes Owner" case is covered by
        # test_commands_excludes_non_public_plugin below.
        self.assertIn(b"Misc", body)

    def test_commands_excludes_non_public_plugin(self):
        # Owner is always loaded by PluginTestCase itself (see
        # supybot.test.PluginTestCase.setUp). Mark it non-public the
        # same way scripts/bootstrap_runtime.py does for the real
        # deploy, and confirm /panel/commands respects it -- this is
        # the same hardening plugins/Misc/plugin.py's patched `list`
        # enforces on the IRC side; this page must not reopen it.
        original = conf.supybot.plugins.Owner.public()
        conf.supybot.plugins.Owner.public.setValue(False)
        try:
            status, body = self._enable_and_get("/panel/commands")
        finally:
            conf.supybot.plugins.Owner.public.setValue(original)
        self.assertEqual(status, 200)
        self.assertNotIn(b">Owner<", body)

    # ---- live preview ----

    def test_live_index_empty_without_channellogger(self):
        status, body = self._enable_and_get("/panel/live")
        self.assertEqual(status, 200)
        self.assertIn(b"decisions", body)  # the decision-feed link always renders

    def test_live_index_lists_enumerated_channel(self):
        status, body = self._enable_and_get("/panel/live")
        self.assertEqual(status, 200)
        self.assertIn(b"libera", body)
        self.assertIn(b"%23windrop", body)

    def test_live_channel_shows_log_tail(self):
        status, body = self._enable_and_get("/panel/live/libera/%23windrop")
        self.assertEqual(status, 200)
        self.assertIn(b"line one", body)
        self.assertIn(b'http-equiv="refresh"', body)

    def test_live_channel_unknown_channel_404(self):
        status, _ = self._enable_and_get("/panel/live/libera/%23nosuchchannel")
        self.assertEqual(status, 404)

    def test_live_channel_path_traversal_404(self):
        status, _ = self._enable_and_get("/panel/live/../%23windrop")
        self.assertEqual(status, 404)

    def test_live_channel_disabled_via_config(self):
        original = conf.supybot.plugins.WebPanel.livePreviewSource()
        conf.supybot.plugins.WebPanel.livePreviewSource.setValue("none")
        try:
            status, body = self._enable_and_get("/panel/live/libera/%23windrop")
        finally:
            conf.supybot.plugins.WebPanel.livePreviewSource.setValue(original)
        self.assertEqual(status, 200)
        self.assertIn(b"disabled", body)

    def test_live_decisions_without_shild_shows_notice(self):
        status, body = self._enable_and_get("/panel/live/decisions")
        self.assertEqual(status, 200)
        self.assertIn(b"not loaded", body)
        self.assertIn(b'http-equiv="refresh"', body)

    # ---- parted-channel retention (2026-08-10) ----

    def _setup_parted_fixture(self):
        """Two log directories under network "test" (matching
        self.irc.network, the only network run_parted_maintenance can
        classify without treating it as "unknown network, leave alone"
        -- see parted.py's module docstring): self.channel (auto-joined
        by ChannelPluginTestCase.setUp, so it's genuinely in
        irc.state.channels) and a second channel the test irc was never
        joined to at all, standing in for a real part.
        """
        (self._log_dir / "test" / self.channel).mkdir(parents=True)
        (self._log_dir / "test" / self.channel / f"{self.channel}.log").write_text(
            "still here\n")
        (self._log_dir / "test" / "#oldchannel").mkdir(parents=True)
        (self._log_dir / "test" / "#oldchannel" / "#oldchannel.log").write_text(
            "old stuff\n")

    def test_parted_channel_shows_annotation_active_channel_does_not(self):
        self._setup_parted_fixture()
        self.assertNotError("config plugins.WebPanel.enable True")
        cb = self.irc.getCallback("WebPanel")._callback
        cb.run_parted_maintenance()

        status, body = _raw_request("GET", "/panel/logs", self._auth_headers())
        self.assertEqual(status, 200)
        self.assertIn(b"oldchannel", body)
        self.assertIn(b"Parted", body)
        # The still-joined channel's own row must NOT carry the
        # annotation -- can't just assertNotIn(b"Parted", ...) since
        # that string legitimately appears elsewhere on the same page
        # for #oldchannel's row.
        text = body.decode("utf-8")
        windrop_row = text[text.index(self.channel):text.index(self.channel) + 200]
        self.assertNotIn("Parted", windrop_row)

    def test_parted_channel_logs_deleted_after_retention_window(self):
        self._setup_parted_fixture()
        self.assertNotError("config plugins.WebPanel.enable True")
        cb = self.irc.getCallback("WebPanel")._callback
        cb.run_parted_maintenance()

        # Backdate the tracked part time well past the retention window
        # rather than waiting -- same "control time via the data, not a
        # real sleep" approach as tests/test_webpanel_parted.py.
        cb._parted.mark_parted("test", "#oldchannel", when=0.0)
        # mark_parted() is a no-op once already tracked (see parted.py)
        # -- clear first so the backdated value actually takes.
        cb._parted.clear("test", "#oldchannel")
        cb._parted.mark_parted("test", "#oldchannel", when=0.0)

        cb.run_parted_maintenance()

        self.assertFalse((self._log_dir / "test" / "#oldchannel").exists())
        status, body = _raw_request("GET", "/panel/logs", self._auth_headers())
        self.assertNotIn(b"oldchannel", body)

    def test_rejoining_a_parted_channel_clears_tracking(self):
        self._setup_parted_fixture()
        self.assertNotError("config plugins.WebPanel.enable True")
        cb = self.irc.getCallback("WebPanel")._callback
        cb.run_parted_maintenance()
        self.assertIsNotNone(cb._parted.parted_at("test", "#oldchannel"))

        self.irc.feedMsg(ircmsgs.join("#oldchannel", prefix=self.prefix))
        while self.irc.takeMsg() is not None:
            pass  # drain MODE/WHO noise from the simulated join
        cb.run_parted_maintenance()
        self.assertIsNone(cb._parted.parted_at("test", "#oldchannel"))

    def test_network_with_no_joined_channels_yet_is_not_treated_as_fully_parted(self):
        """2026-08-14 fix: right after a fresh connect (or any moment
        before the initial autojoin has synced), irc.state.channels can
        be legitimately empty for a network that's very much alive --
        the OLD code treated "an Irc object exists in world.ircs" alone
        as "this network is known, so anything not in its (empty)
        channel list just parted", mass-marking every logged channel on
        that network. Real incident: every one of a live deployment's
        ~13 real channels got mass-marked parted at the exact timestamp
        of a routine bot restart, because plugin.py's periodic check
        runs with now=True -- immediately at plugin init, before any
        join has synced."""
        self._setup_parted_fixture()
        self.assertNotError("config plugins.WebPanel.enable True")
        cb = self.irc.getCallback("WebPanel")._callback
        # Enabling above already triggered one real run_parted_maintenance
        # (plugin.py's periodic event fires with now=True) against GENUINE
        # channel state -- reset that so the assertions below test ONLY
        # the effect of the empty-channel-list call below, not state left
        # over from that earlier, accurate pass.
        cb._parted._parted.clear()

        # Simulate the mid-connect moment: the Irc object exists (as
        # self.irc always does in this harness) but hasn't joined
        # anything yet.
        self.irc.state.channels.clear()
        cb.run_parted_maintenance()

        self.assertIsNone(cb._parted.parted_at("test", self.channel),
                           "a still-joined channel must not be marked parted "
                           "just because the network briefly showed 0 joins")
        self.assertIsNone(cb._parted.parted_at("test", "#oldchannel"),
                           "a channel with no PRIOR tracked state must not be "
                           "freshly marked parted off an empty-channel-list "
                           "network either -- the whole network must be "
                           "skipped, not selectively trusted")


class WebPanelWithShildTestCase(_LoggedIn, ChannelHTTPPluginTestCase):
    """Exercises the overview/scans/stats/gate routes with real, loaded
    Shild + ChannelStats instances -- WebPanelHTTPTestCase above
    deliberately never loads either, to prove the no-plugin degradation
    path; this class proves the happy path instead.
    """
    plugins = ("WebPanel", "Shild", "ChannelStats")
    config = {
        "servers.http.keepAlive": True,
        "plugins.WebPanel.enable": False,
        # Fast background-refresh intervals so tests don't wait anywhere
        # near the real 300s/900s production defaults -- these are read
        # once at WebPanelCallback construction time (see http.py), i.e.
        # when `enable` first flips True, so setting them here (applied
        # by PluginTestCase.setUp BEFORE any test body runs) is early
        # enough.
        "plugins.WebPanel.summaryRefreshSecs": 1,
        "plugins.WebPanel.gateRefreshSecs": 1,
    }

    def setUp(self):
        self._tmpdir = tempfile.mkdtemp()
        secrets_path = Path(self._tmpdir) / "secrets.json"
        secrets_path.write_text(json.dumps({
            "web_panel_user": TEST_USER,
            "web_panel_password_hash": hash_password(TEST_PASS, iterations=100),
        }))
        conf.supybot.plugins.WebPanel.secretsPath.setValue(str(secrets_path))
        conf.supybot.plugins.WebPanel.allowedHosts.setValue(
            ["127.0.0.1:8080", "localhost:8080"])

        # 2026-08-24 fix: captured and restored in tearDown below --
        # PluginTestCase's own restore machinery only tracks this
        # class's `config` dict, not a direct .setValue() call like
        # these three. Left unrestored, a later test/class in the same
        # process (including Shild's OWN test suite) could read
        # Shild.shadowDataPath pointing at THIS test's already-deleted
        # tmpdir -- a real, reproducible cascade of FileNotFoundErrors
        # found while adding WebPanelWriteTestCase, which had the
        # identical, previously-latent leak (see that class's setUp/
        # tearDown for the fuller incident writeup).
        self._orig_shild_model_path = conf.supybot.plugins.Shild.classifier.modelPath()
        self._orig_shild_shadow_path = conf.supybot.plugins.Shild.shadowDataPath()
        self._orig_shild_evidence_enabled = conf.supybot.plugins.Shild.evidence.enabled()

        model_path = str(Path(self._tmpdir) / "model.npz")
        _write_dummy_model(model_path, bias_toward="allow")
        conf.supybot.plugins.Shild.classifier.modelPath.setValue(model_path)
        data_path = Path(self._tmpdir) / "shadow.jsonl"
        conf.supybot.plugins.Shild.shadowDataPath.setValue(str(data_path))
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)

        self._isolate_audit()
        super(ChannelHTTPPluginTestCase, self).setUp()
        httpserver.startServer()

    def tearDown(self):
        httpserver.stopServer()
        conf.supybot.plugins.Shild.classifier.modelPath.setValue(
            self._orig_shild_model_path)
        conf.supybot.plugins.Shild.shadowDataPath.setValue(self._orig_shild_shadow_path)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(
            self._orig_shild_evidence_enabled)
        self._restore_audit()
        super(ChannelHTTPPluginTestCase, self).tearDown()

    def test_overview_shows_real_shild_status(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        status, body = _raw_request("GET", "/panel/", self._auth_headers())
        self.assertEqual(status, 200)
        self.assertIn(b"classifier", body)
        self.assertIn(b"worker", body)
        self.assertNotIn(b"not loaded", body)

    def test_overview_lists_observe_only_channels(self):
        node = conf.supybot.plugins.Shild.protection.observeOnlyChannels
        node.setValue(["test/#watchonly"])
        try:
            self.assertNotError("config plugins.WebPanel.enable True")
            status, body = _raw_request("GET", "/panel/", self._auth_headers())
            self.assertEqual(status, 200)
            self.assertIn(b"Observe-only channels", body)
            self.assertIn(b"test/#watchonly", body)
        finally:
            node.setValue([])

    def _poll_until(self, path, needle: bytes, timeout=5.0):
        """Polls a route until `needle` appears in the body or `timeout`
        elapses -- used for the SummaryCache-backed pages, whose
        background thread computes asynchronously (see stats.py)."""
        deadline = time.time() + timeout
        status, body = None, b""
        while time.time() < deadline:
            status, body = _raw_request("GET", path, self._auth_headers())
            if needle in body:
                return status, body
            time.sleep(0.05)
        return status, body

    def test_stats_shows_channelstats_table(self):
        # ChannelPluginTestCase's own setUp already puts the bot in
        # self.channel ("#test") via a real JOIN, which ChannelStats
        # (loaded -- see this class's `plugins`) legitimately records --
        # so "zero stats" is never actually true once ChannelStats is
        # loaded in this harness. Assert the real row renders instead.
        self.assertNotError("config plugins.WebPanel.enable True")
        status, body = _raw_request("GET", "/panel/stats", self._auth_headers())
        self.assertEqual(status, 200)
        self.assertIn(b"#test", body)
        self.assertIn(b"messages", body)  # table header

    def test_stats_shows_computed_summary_once_ready(self):
        data_path = conf.supybot.plugins.Shild.shadowDataPath()
        Path(data_path).write_text(json.dumps({
            "ts": 1700000000.0, "network": "libera", "channel": "#windrop",
            "nick": "carol", "host": "9.9.9.9",
            "fused": {"action": "warn", "confidence": 0.6, "source": "classifier"},
        }) + "\n")
        self.assertNotError("config plugins.WebPanel.enable True")
        # The JSON dump inside <pre> is HTML-escaped by render.py (as it
        # must be -- see render.py's module docstring on why escaping
        # applies everywhere, including here), so the literal substring
        # in the response body has &quot; in place of every ".
        status, body = self._poll_until("/panel/stats", b"Busiest channels")
        self.assertEqual(status, 200)
        self.assertIn(b"<h3>1</h3><p>Decisions</p>", body)
        self.assertIn(b"<h3>1</h3><p>Warned</p>", body)
        self.assertIn(b"libera/#windrop", body)

    def test_stats_shows_activity_heatmap_once_ready(self):
        data_path = conf.supybot.plugins.Shild.shadowDataPath()
        Path(data_path).write_text(json.dumps({
            "ts": 1700000000.0, "network": "libera", "channel": "#windrop",
            "nick": "erin", "host": "9.9.9.10",
            "fused": {"action": "allow", "confidence": 0.1, "source": "classifier"},
        }) + "\n")
        self.assertNotError("config plugins.WebPanel.enable True")
        # Timezone-independent on purpose (the bucket a fixed unix
        # timestamp lands in depends on the test machine's local time) --
        # just prove the grid rendered with a real, non-empty count rather
        # than the "no timestamped events" placeholder, and that it's kept
        # OUT of the raw JSON dump below it (aggregate_block's <pre>
        # block), which is what stats.py's own docstring on this split
        # promises.
        status, body = self._poll_until("/panel/stats", b"Activity heatmap")
        self.assertEqual(status, 200)
        self.assertIn(b"Activity heatmap", body)
        self.assertIn(b'class="heat-4"', body)  # the one event is the max -> hottest bucket
        self.assertNotIn(b"&quot;activity_heatmap&quot;", body)

    def test_gate_shows_computed_report_once_ready(self):
        data_path = conf.supybot.plugins.Shild.shadowDataPath()
        Path(data_path).write_text(json.dumps({
            "ts": 1700000000.0, "network": "libera", "channel": "#windrop",
            "nick": "dave", "host": "8.8.8.8",
            "fused": {"action": "warn", "confidence": 0.6, "source": "classifier"},
            "fused_raw": {"action": "ban", "confidence": 0.9, "source": "classifier"},
            "gate": {"applied": True, "rule": "downgrade"},
        }) + "\n")
        self.assertNotError("config plugins.WebPanel.enable True")
        status, body = self._poll_until("/panel/gate", b"Decisions checked")
        self.assertEqual(status, 200)
        self.assertIn(b"Changed by evidence", body)
        self.assertIn(b"Latest changed decisions", body)
        self.assertIn(b"dave", body)
        self.assertIn(b"ban to <strong>warn</strong>", body)

    def test_scans_picks_up_shadow_data_path_from_shild(self):
        # WebPanel.shadowDataPath is left empty -- it should derive the
        # path from Shild's own registry value, not need its own copy.
        data_path = conf.supybot.plugins.Shild.shadowDataPath()
        Path(data_path).write_text(json.dumps({
            "ts": 1700000000.0, "network": "libera", "channel": "#windrop",
            "nick": "bob", "host": "5.6.7.8",
            "fused": {"action": "ban", "confidence": 0.95, "source": "classifier"},
        }) + "\n")
        self.assertNotError("config plugins.WebPanel.enable True")
        status, body = _raw_request("GET", "/panel/scans", self._auth_headers())
        self.assertEqual(status, 200)
        self.assertIn(b"bob", body)
        self.assertIn(b"ban", body)

    def test_live_decisions_shows_real_join_event(self):
        # A real join to an ENABLED channel goes through Shild's
        # _handle_event -> context.snapshot(), which records it into
        # ContextStore's global event ring -- this is the actual data
        # source /panel/live/decisions reads, independent of the
        # shadow_decisions.jsonl file the other tests above write
        # directly.
        conf.supybot.plugins.Shild.enabled.get(self.channel).setValue(True)
        from supybot import ircmsgs
        self.irc.feedMsg(ircmsgs.IrcMsg(
            command="JOIN", args=(self.channel,),
            prefix="livejoiner!~ident@203.0.113.7"))
        self.assertNotError("config plugins.WebPanel.enable True")
        status, body = _raw_request("GET", "/panel/live/decisions", self._auth_headers())
        self.assertEqual(status, 200)
        self.assertIn(b"livejoiner", body)
        self.assertNotIn(b"not loaded", body)


class WebPanelWriteTestCase(_LoggedIn, ChannelHTTPPluginTestCase):
    """Covers the write surface added 2026-08-24 (/panel/controls/...) --
    the shared gate chain (writeEnabled/host/auth/Content-Type/Origin/
    CSRF), and one real round-trip per write route (GET the page, pull
    the actually-rendered CSRF token, POST a real change, assert the
    underlying state genuinely changed) -- see http.py's _dispatch_post
    docstring for the exact gate order these tests pin.
    """
    plugins = ("WebPanel", "Shild", "SpamGuard")
    config = {
        "servers.http.keepAlive": True,
        "plugins.WebPanel.enable": False,
        "plugins.WebPanel.writeEnabled": True,
    }

    def setUp(self):
        self._tmpdir = tempfile.mkdtemp()
        secrets_path = Path(self._tmpdir) / "secrets.json"
        secrets_path.write_text(json.dumps({
            "web_panel_user": TEST_USER,
            "web_panel_password_hash": hash_password(TEST_PASS, iterations=100),
        }))
        conf.supybot.plugins.WebPanel.secretsPath.setValue(str(secrets_path))
        conf.supybot.plugins.WebPanel.allowedHosts.setValue(
            ["127.0.0.1:8080", "localhost:8080"])

        # 2026-08-24 fix, found via a real cross-test failure cascade:
        # every value below is set directly via .setValue(), which
        # PluginTestCase's own restore machinery does NOT track (only
        # this class's `config` dict is restored automatically -- see
        # supybot/test.py's PluginTestCase.setUp/tearDown). Left
        # unrestored, Shild.shadowDataPath in particular kept pointing at
        # THIS test's own tmpdir (already deleted by the time a LATER
        # test ran) into whatever ran next in the same process -- caught
        # as a real, reproducible cascade of FileNotFoundErrors across
        # ~26 of Shild's OWN, otherwise-unrelated tests. Capture the
        # pre-test value of each and restore it in tearDown, same
        # discipline already established elsewhere in this file for
        # ignoreList/protection.killSwitch.
        self._orig_shild_model_path = conf.supybot.plugins.Shild.classifier.modelPath()
        self._orig_shild_shadow_path = conf.supybot.plugins.Shild.shadowDataPath()
        self._orig_shild_evidence_enabled = conf.supybot.plugins.Shild.evidence.enabled()
        self._orig_shild_enforcement_path = conf.supybot.plugins.Shild.enforcementLogPath()
        self._orig_shild_reviews_path = conf.supybot.plugins.Shild.humanReviewsPath()
        self._orig_shild_unbans_path = conf.supybot.plugins.Shild.pendingUnbansPath()
        self._orig_spamguard_terms_path = conf.supybot.plugins.SpamGuard.termsPath()

        model_path = str(Path(self._tmpdir) / "model.npz")
        _write_dummy_model(model_path, bias_toward="allow")
        conf.supybot.plugins.Shild.classifier.modelPath.setValue(model_path)
        conf.supybot.plugins.Shild.shadowDataPath.setValue(
            str(Path(self._tmpdir) / "shadow.jsonl"))
        conf.supybot.plugins.Shild.evidence.enabled.setValue(False)
        conf.supybot.plugins.Shild.ignoreList.setValue([])
        # Shild's __init__ snapshots enforcementLogPath/pendingUnbansPath
        # into its Collector/UnbanQueue (humanReviewsPath is read live),
        # so these must be set BEFORE super().setUp() builds the plugin --
        # and pointed into tmpdir so a review test's pending-unban file
        # never lands in the repo's data/ dir.
        conf.supybot.plugins.Shild.enforcementLogPath.setValue(
            str(Path(self._tmpdir) / "enforcement.jsonl"))
        conf.supybot.plugins.Shild.humanReviewsPath.setValue(
            str(Path(self._tmpdir) / "human_reviews.jsonl"))
        conf.supybot.plugins.Shild.pendingUnbansPath.setValue(
            str(Path(self._tmpdir) / "pending_unbans.json"))

        conf.supybot.plugins.SpamGuard.termsPath.setValue(
            str(Path(self._tmpdir) / "terms.json"))

        self._isolate_audit()
        super(ChannelHTTPPluginTestCase, self).setUp()
        httpserver.startServer()

    def tearDown(self):
        httpserver.stopServer()
        # ignoreList and protection.killSwitch are GLOBAL values tests
        # set directly via real POST writes, not through this class's
        # `config` dict (which is all PluginTestCase's own restore
        # machinery tracks) -- same cross-test state-leak class
        # documented repeatedly elsewhere in this codebase (UndernetX's
        # auth.username/.password, Shild's own ignoreList history).
        # Caught for real, 2026-08-24: test_write_gate_chain's own
        # CSRF/Origin round-trip disarms the killSwitch as its very last
        # step and never re-arms it, which made test_killswitch_writes's
        # OWN initial assertTrue(killSwitch()) fail whenever it happened
        # to run after test_write_gate_chain in the same process.
        conf.supybot.plugins.Shild.ignoreList.setValue([])
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(True)
        # Restore the values captured in setUp -- see the comment there
        # for the real incident this fixes.
        conf.supybot.plugins.Shild.classifier.modelPath.setValue(
            self._orig_shild_model_path)
        conf.supybot.plugins.Shild.shadowDataPath.setValue(self._orig_shild_shadow_path)
        conf.supybot.plugins.Shild.evidence.enabled.setValue(
            self._orig_shild_evidence_enabled)
        conf.supybot.plugins.Shild.enforcementLogPath.setValue(
            self._orig_shild_enforcement_path)
        conf.supybot.plugins.Shild.humanReviewsPath.setValue(
            self._orig_shild_reviews_path)
        conf.supybot.plugins.Shild.pendingUnbansPath.setValue(
            self._orig_shild_unbans_path)
        conf.supybot.plugins.SpamGuard.termsPath.setValue(self._orig_spamguard_terms_path)
        self._restore_audit()
        super(ChannelHTTPPluginTestCase, self).tearDown()

    def _get_token(self, path: str) -> str:
        status, body = _raw_request("GET", path, self._auth_headers())
        self.assertEqual(status, 200)
        return _extract_csrf_token(body)

    def _post(self, path: str, form: dict, origin_ok: bool = True):
        headers = self._auth_headers()
        if origin_ok:
            headers["Origin"] = "http://127.0.0.1:8080"
        return _raw_post_request(path, form=form, headers=headers)

    # ---- gate chain (consolidated into few enable() cycles -- see class
    # docstring: this box is resource-constrained and a separate real
    # httpserver.startServer()/stopServer() + WebPanelCallback hook/unhook
    # per test method adds up fast across many methods) ----

    def test_write_gate_chain(self):
        """One cohesive walk through _dispatch_post's exact gate order
        (see its own docstring): writeEnabled -> Host+session -> Content-Type
        duck-typing -> Origin/Referer -> route match -> (per-handler) CSRF
        token. Each stage is independently provoked and asserted."""
        # 1. writeEnabled False -> 403 before even Host/auth is checked
        # (no session at all -- would redirect if checked first).
        self.assertNotError("config plugins.WebPanel.writeEnabled False")
        self.assertNotError("config plugins.WebPanel.enable True")
        status, _ = _raw_request("POST", "/panel/controls/killswitch", DEFAULT_HEADERS)
        self.assertEqual(status, 403)

        self.assertNotError("config plugins.WebPanel.writeEnabled True")

        # 2. No session -> sent to the login page, nothing else.
        status, _body, sent = _exchange(
            "POST", "/panel/controls/killswitch", ORIGIN_HEADERS)
        self.assertEqual((status, sent["Location"]), (303, "/panel/login"))

        # 3. Bad Host -> 400, before the session.
        headers = self._auth_headers({"Host": "evil.example.com"})
        status, _ = _raw_request("POST", "/panel/controls/killswitch", headers)
        self.assertEqual(status, 400)

        # 4. Non-urlencoded Content-Type -> 415.
        status, _ = _raw_post_request(
            "/panel/controls/killswitch", body=b'{"key": "x"}',
            content_type="application/json", headers=self._auth_headers())
        self.assertEqual(status, 415)

        # 5. Origin present but wrong -> 403.
        status, _ = _raw_post_request(
            "/panel/controls/killswitch", form={},
            headers=self._auth_headers({"Origin": "http://evil.example"}))
        self.assertEqual(status, 403)

        # 6. Neither Origin nor Referer -> 403 (the load-bearing rule --
        # NOT silently allowed through).
        status, _ = _raw_post_request(
            "/panel/controls/killswitch", form={}, headers=self._auth_headers())
        self.assertEqual(status, 403)

        # 7. Unknown /controls/ path, but otherwise a valid request -> 405.
        status, _ = self._post("/panel/controls/does-not-exist", {})
        self.assertEqual(status, 405)

        # 8. Wrong CSRF token -> 303 redirect, but NOTHING actually
        # changes (the real assertion -- not just the status code).
        conf.supybot.plugins.Shild.protection.killSwitch.setValue(True)
        status, _ = self._post(
            "/panel/controls/killswitch",
            {"key": "shild_kill_switch", "value": "false", "csrf": "garbage",
             "confirm": "1"})
        self.assertEqual(status, 303)
        self.assertTrue(conf.supybot.plugins.Shild.protection.killSwitch())

        # 9. Same-origin Referer (no Origin header) is accepted --
        # Referrer-Policy is "same-origin" (2026-08-24, was "no-referrer")
        # specifically so this works for a real browser form submission
        # that omits Origin. Also proves a REAL token round-trips.
        token = self._get_token("/panel/controls")
        headers = self._auth_headers({"Referer": "http://127.0.0.1:8080/panel/controls"})
        status, _ = _raw_post_request(
            "/panel/controls/killswitch",
            form={"key": "shild_kill_switch", "value": "false", "csrf": token,
                  "confirm": "1"},
            headers=headers)
        self.assertEqual(status, 303)
        self.assertFalse(conf.supybot.plugins.Shild.protection.killSwitch())

    # ---- round trips: one real GET -> extract token -> POST -> assert state changed ----

    def test_killswitch_writes(self):
        self.assertNotError("config plugins.WebPanel.enable True")

        # Round trip: the dangerous direction (disarm) with confirmation
        # actually flips the value.
        self.assertTrue(conf.supybot.plugins.Shild.protection.killSwitch())
        token = self._get_token("/panel/controls")
        status, _ = self._post(
            "/panel/controls/killswitch",
            {"key": "shild_kill_switch", "value": "false", "csrf": token,
             "confirm": "1"})
        self.assertEqual(status, 303)
        self.assertFalse(conf.supybot.plugins.Shild.protection.killSwitch())

        # The safe direction (re-arm) needs no confirmation.
        token = self._get_token("/panel/controls")
        status, _ = self._post(
            "/panel/controls/killswitch",
            {"key": "shild_kill_switch", "value": "true", "csrf": token})
        self.assertEqual(status, 303)
        self.assertTrue(conf.supybot.plugins.Shild.protection.killSwitch())

        # The dangerous direction WITHOUT confirmation is refused.
        token = self._get_token("/panel/controls")
        status, _ = self._post(
            "/panel/controls/killswitch",
            {"key": "shild_kill_switch", "value": "false", "csrf": token})
        self.assertEqual(status, 303)
        self.assertTrue(conf.supybot.plugins.Shild.protection.killSwitch(),
                         "killswitch must NOT have been disarmed without confirmation")

    def test_ignore_list_writes(self):
        self.assertNotError("config plugins.WebPanel.enable True")

        token = self._get_token("/panel/controls")
        status, _ = self._post(
            "/panel/controls/ignore",
            {"action": "add", "host": "203.0.113.5", "csrf": token})
        self.assertEqual(status, 303)
        self.assertIn("203.0.113.5", conf.supybot.plugins.Shild.ignoreList())

        # Nick-shaped input is rejected outright -- the web form is
        # host/IP only (see controls.py's docstring for why).
        token = self._get_token("/panel/controls")
        status, _ = self._post(
            "/panel/controls/ignore",
            {"action": "add", "host": "someNick", "csrf": token})
        self.assertEqual(status, 303)
        self.assertNotIn("someNick", conf.supybot.plugins.Shild.ignoreList())

        token = self._get_token("/panel/controls")
        status, _ = self._post(
            "/panel/controls/ignore",
            {"action": "remove", "host": "203.0.113.5", "csrf": token})
        self.assertEqual(status, 303)
        self.assertNotIn("203.0.113.5", conf.supybot.plugins.Shild.ignoreList())

    def test_home_page_is_a_dashboard_with_live_status(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        status, body = _raw_request("GET", "/panel/", self._auth_headers())
        page = body.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertIn("Needs attention", page)
        self.assertIn("Protection", page)
        self.assertIn("Recent actions", page)
        self.assertIn("Ban accuracy (Shild)", page)
        # The main-thread warm pass fills the snapshot (it also runs once at enable).
        self.irc.getCallback("WebPanel")._run_controls_warm()
        status, body = _raw_request("GET", "/panel/", self._auth_headers())
        page = body.decode("utf-8")
        self.assertNotIn("Live status has not been collected yet", page)
        self.assertIn(self.irc.network, page)

    def test_history_undo_lifts_a_matching_ban_and_forgets_the_host(self):
        import time as _t
        import tempfile
        from pathlib import Path as _P
        from supybot.irclib import ChannelState
        from SpamGuard import hostbans
        from WebPanel import plugin as wp
        self.assertNotError("config plugins.WebPanel.enable True")
        spamguard = self.irc.getCallback("SpamGuard")
        original = spamguard._host_bans
        spamguard._host_bans = hostbans.HostBanStore(_P(tempfile.mkdtemp()) / "hb.json")
        spamguard._host_bans.record("203.0.113.60", "r", 1, "t", "content", now=_t.time())
        state = ChannelState()
        state.ops.add(self.irc.nick)
        state.bans.update({"*!*@203.0.113.60", "*!*@203.0.113.61", "*!*@*"})
        self.irc.state.channels["#undo"] = state
        self.irc.afterConnect = True
        try:
            while self.irc.takeMsg() is not None:
                pass
            # The runner lifts only the matching ban, never the catch-all.
            wp._run_unban(self.irc.network, "#undo", "203.0.113.60")
            sent = []
            while (m := self.irc.takeMsg()) is not None:
                sent.append(m)
            self.assertEqual([m.args for m in sent if m.command == "MODE"],
                             [("#undo", "-b", "*!*@203.0.113.60")])
            # Not opped: nothing is sent.
            state.ops.clear()
            wp._run_unban(self.irc.network, "#undo", "203.0.113.60")
            self.assertIsNone(self.irc.takeMsg())

            # The history page only carries a token when a row has an Undo button, so
            # give it one real enforced action to show.
            log_file = _P(tempfile.mkdtemp()) / "spamguard_actions.jsonl"
            import json as _json
            log_file.write_text(_json.dumps({
                "ts": _t.time(), "network": self.irc.network, "channel": "#undo",
                "outcome": "enforced", "via": "native", "term": "t", "field": "content",
                "target": {"nick": "n", "host": "203.0.113.60"}}) + "\n")
            log_node = conf.supybot.plugins.SpamGuard.logPath
            old_log = log_node()
            log_node.setValue(str(log_file))
            try:
                token = self._get_token("/panel/history")
            finally:
                log_node.setValue(old_log)
            # The POST validates, forgets the host, and answers with a redirect.
            status, _ = self._post("/panel/controls/history/undo", {
                "network": self.irc.network, "channel": "#undo",
                "host": "203.0.113.60", "csrf": token})
            self.assertEqual(status, 303)
            self.assertEqual(spamguard.web_hostbans(), [])
            status, _ = self._post("/panel/controls/history/undo", {
                "network": self.irc.network, "channel": "not a channel",
                "host": "203.0.113.60", "csrf": "stale"})
            self.assertEqual(status, 303)
        finally:
            spamguard._host_bans = original
            self.irc.state.channels.pop("#undo", None)

    def test_devin_review_saves_only_a_mark(self):
        import json as _json
        from pathlib import Path as _P
        from unittest import mock
        from WebPanel import http as webpanel_http
        self.assertNotError("config plugins.WebPanel.enable True")
        self.assertNotError("config plugins.WebPanel.writeEnabled True")
        log = _P(self._tmpdir) / "devin_advice.jsonl"
        log.write_text(_json.dumps({
            "ts": 1.5, "host": "h.example", "network": "test", "ok": True,
            "action": "ban"}) + "\n")
        marks = _P(self._tmpdir) / "devin_reviews.jsonl"
        cls = type(self.irc.getCallback("WebPanel"))
        with mock.patch.object(cls, "devin_log_path", return_value=str(log)), \
                mock.patch.object(webpanel_http._DEVIN_STATUS, "get",
                                  return_value=(True, "")):
            _status, page = _raw_request("GET", "/panel/devin", self._auth_headers())
            token = _re.search(rb'name="csrf" value="([^"]*)">'
                               rb'<button type="submit" name="verdict"', page).group(1)

            def post(key, csrf_token):
                form = urllib.parse.urlencode(
                    {"key": key, "verdict": "warn", "csrf": csrf_token}).encode()
                return _exchange(
                    "POST", "/panel/controls/devin/review", body=form,
                    headers=dict(self._auth_headers(), Origin="http://127.0.0.1:8080",
                                 **{"Content-Type": "application/x-www-form-urlencoded",
                                    "Content-Length": str(len(form))}))[2]["Location"]

            self.assertIn("flash=csrf_expired", post("1.5|h.example", "bad"))
            self.assertIn("flash=devin_unknown", post("9.0|nope", token.decode()))
            self.assertFalse(marks.exists())
            self.assertIn("flash=devin_reviewed", post("1.5|h.example", token.decode()))
            _status, page = _raw_request("GET", "/panel/devin", self._auth_headers())
        self.assertIn(b"<strong>warn (Devin wrong)</strong>", page)
        self.assertEqual(_json.loads(marks.read_text())["verdict"], "warn")

    def test_devin_ban_button_arms_only_with_confirmation(self):
        from unittest import mock
        from WebPanel import http as webpanel_http
        self.assertNotError("config plugins.WebPanel.enable True")
        self.assertNotError("config plugins.WebPanel.writeEnabled True")
        node = conf.supybot.plugins.Shild.devin.banEnabled
        self.assertFalse(node())
        with mock.patch.object(webpanel_http._DEVIN_STATUS, "get",
                               return_value=(True, "")):
            _status, page = _raw_request("GET", "/panel/devin", self._auth_headers())
            self.assertIn(b"Disarmed (advice only)", page)
            token = _re.search(rb'name="csrf" value="([^"]*)"><label class="dangerous',
                               page).group(1).decode()

            def post(**extra):
                form = urllib.parse.urlencode(dict(
                    {"key": "devin_ban", "value": "true", "back": "devin",
                     "csrf": token}, **extra)).encode()
                return _exchange(
                    "POST", "/panel/controls/killswitch", body=form,
                    headers=dict(self._auth_headers(), Origin="http://127.0.0.1:8080",
                                 **{"Content-Type": "application/x-www-form-urlencoded",
                                    "Content-Length": str(len(form))}))[2]["Location"]

            try:
                self.assertIn("/panel/devin?flash=confirmation_required", post())
                self.assertFalse(node())
                self.assertIn("/panel/devin?flash=killswitch_set", post(confirm="1"))
                self.assertTrue(node())
            finally:
                node.setValue(False)

    def test_allow_review_saves_only_a_mark(self):
        import json as _json
        from pathlib import Path as _P
        from unittest import mock
        self.assertNotError("config plugins.WebPanel.enable True")
        self.assertNotError("config plugins.WebPanel.writeEnabled True")
        shadow = _P(self._tmpdir) / "allow_shadow.jsonl"
        shadow.write_text(_json.dumps({
            "source": "limnoria-shadow", "ts": 2.5, "network": "test",
            "channel": "#a", "nick": "n", "host": "h.example",
            "fused": {"action": "allow"}}) + "\n")
        marks = _P(self._tmpdir) / "allow_marks.jsonl"
        cls = type(self.irc.getCallback("WebPanel"))
        with mock.patch.object(cls, "shadow_data_path", return_value=str(shadow)), \
                mock.patch.object(cls, "human_reviews_path", return_value=str(marks)), \
                mock.patch.object(cls, "shild_callback", return_value=object()):
            _status, page = _raw_request(
                "GET", "/panel/history?include=1&host=x", self._auth_headers())
            form_html = page.split(b"history/allowreview", 1)[1]
            token = _re.search(rb'name="csrf" value="([^"]*)"', form_html).group(1)

            def post(key, csrf_token, verdict="ban"):
                form = urllib.parse.urlencode(
                    {"key": key, "verdict": verdict, "csrf": csrf_token,
                     "back": "include=1"}).encode()
                return _exchange(
                    "POST", "/panel/controls/history/allowreview", body=form,
                    headers=dict(self._auth_headers(), Origin="http://127.0.0.1:8080",
                                 **{"Content-Type": "application/x-www-form-urlencoded",
                                    "Content-Length": str(len(form))}))[2]["Location"]

            ignored = list(conf.supybot.plugins.Shild.ignoreList())
            key = "test|#a|h.example|2.5"
            self.assertIn("flash=csrf_expired", post(key, "bad"))
            self.assertIn("flash=allow_unknown", post("test|#a|nope|2.5", token.decode()))
            self.assertIn("flash=invalid_input", post(key, token.decode(), "kill"))
            self.assertFalse(marks.exists())
            location = post(key, token.decode())
            self.assertIn("flash=allow_reviewed", location)
            self.assertIn("include=1", location)
            saved = _json.loads(marks.read_text())
            self.assertEqual((saved["verdict"], saved["ban_id"], saved["target_ts"]),
                             ("ban", None, 2.5))
            self.assertEqual(list(conf.supybot.plugins.Shild.ignoreList()), ignored)

    def test_history_review_right_wrong_round_trip(self):
        """The history page's Right/Wrong buttons -- the web twin of the
        owner-only `shildreview` -- through the real POST route: same
        _review_ban code path, humanReviewsPath record with the panel
        username as reviewer, ignore-list add + pending-unban lift on
        "wrong", and refusal of any second verdict."""
        import json as _json
        import time as _t
        from pathlib import Path as _P
        from supybot.irclib import ChannelState
        self.assertNotError("config plugins.WebPanel.enable True")
        shild = self.irc.getCallback("Shild")
        enf_path = _P(self._tmpdir) / "enforcement.jsonl"
        rev_path = _P(self._tmpdir) / "human_reviews.jsonl"
        state = ChannelState()
        state.ops.add(self.irc.nick)
        state.bans.add("*!*@203.0.113.80")
        self.irc.state.channels["#rv"] = state
        self.irc.afterConnect = True
        try:
            enf_path.write_text(_json.dumps({
                "schema_version": 1, "source": "limnoria-shild-enforcement",
                "id": 7, "ts": _t.time(), "network": self.irc.network,
                "channel": "#rv",
                "target": {"nick": "baduser", "ident": "~bad",
                           "host": "203.0.113.80"},
                "ban_mask": "*!*@203.0.113.80",
                "reason": "SHILD: 203.0.113.80 (score: 0.9) [ID: 7]",
                "duration_secs": 3600, "unban_at": _t.time() + 3600,
                "via": "native",
                "fused_decision": {"action": "ban", "confidence": 0.9,
                                   "source": "classifier", "reason": "x"},
            }) + "\n")
            # A pending unban for the same mask, so "wrong" has a real
            # lift to perform. lift_now runs inline here because the
            # test's POST handler shares Shild's main-thread ident (see
            # _lift_pending_unban) -- the schedule handoff itself is for
            # the production HTTP thread.
            shild._unbans.add(self.irc.network, "#rv", "*!*@203.0.113.80",
                              "native", _t.time() + 3600)
            while self.irc.takeMsg() is not None:
                pass

            status, body = _raw_request("GET", "/panel/history",
                                        self._auth_headers())
            self.assertEqual(status, 200)
            page = body.decode("utf-8")
            self.assertIn('action="/panel/controls/history/review"', page)
            # The review form's OWN csrf scope -- the page can also render
            # an undo-scoped token, so the generic first-token extractor
            # would grab the wrong one.
            m = re.search(
                r'action="/panel/controls/history/review".*?'
                r'name="csrf" value="([^"]*)"', page, re.S)
            self.assertIsNotNone(m, "no review-scoped CSRF token on page")
            token = html.unescape(m.group(1))

            form_body = urllib.parse.urlencode({
                "ban_id": "7", "verdict": "wrong", "csrf": token,
                "back": "plugin=Shild"}).encode("utf-8")
            status, _, headers = _exchange(
                "POST", "/panel/controls/history/review",
                headers=dict(self._auth_headers(), Origin="http://127.0.0.1:8080",
                             **{"Content-Type": "application/x-www-form-urlencoded",
                                "Content-Length": str(len(form_body))}),
                body=form_body)
            self.assertEqual(status, 303)
            self.assertTrue(headers["Location"].startswith(
                "/panel/history?plugin=Shild&flash="), headers["Location"])
            reviews = [_json.loads(line)
                       for line in rev_path.read_text().splitlines()]
            self.assertEqual(len(reviews), 1)
            self.assertEqual(reviews[0]["verdict"], "allow")
            self.assertEqual(reviews[0]["ban_id"], 7)
            self.assertEqual(reviews[0]["reviewer"], TEST_USER)
            self.assertIn("203.0.113.80",
                          conf.supybot.plugins.Shild.ignoreList())
            # The pending unban was lifted for real: MODE -b went out.
            sent = []
            while (msg := self.irc.takeMsg()) is not None:
                sent.append(msg)
            self.assertIn(("#rv", "-b", "*!*@203.0.113.80"),
                          [m.args for m in sent if m.command == "MODE"])

            # A second click on the same ban is refused -- still one
            # record, and the wrong-side effects do not re-run.
            status, _ = self._post("/panel/controls/history/review", {
                "ban_id": "7", "verdict": "right", "csrf": token})
            self.assertEqual(status, 303)
            self.assertEqual(len(rev_path.read_text().splitlines()), 1)

            # Unknown id, bogus verdict, and a bad CSRF token are all
            # refused without writing anything.
            status, _ = self._post("/panel/controls/history/review", {
                "ban_id": "999", "verdict": "right", "csrf": token})
            self.assertEqual(status, 303)
            status, _ = self._post("/panel/controls/history/review", {
                "ban_id": "7", "verdict": "bogus", "csrf": token})
            self.assertEqual(status, 303)
            status, _ = self._post("/panel/controls/history/review", {
                "ban_id": "7", "verdict": "right", "csrf": "garbage"})
            self.assertEqual(status, 303)
            self.assertEqual(len(rev_path.read_text().splitlines()), 1)

            # The recorded verdict replaces the buttons on the page.
            status, body = _raw_request("GET", "/panel/history",
                                        self._auth_headers())
            self.assertEqual(status, 200)
            self.assertIn(b"marked wrong by testuser", body)
            self.assertNotIn(
                b'action="/panel/controls/history/review"', body)
        finally:
            self.irc.state.channels.pop("#rv", None)
            shild._unbans.stop()

    def test_hostbans_page_lists_and_removes(self):
        import tempfile
        from pathlib import Path as _P
        from SpamGuard import hostbans
        self.assertNotError("config plugins.WebPanel.enable True")
        spamguard = self.irc.getCallback("SpamGuard")
        original = spamguard._host_bans
        spamguard._host_bans = hostbans.HostBanStore(
            _P(tempfile.mkdtemp()) / "hostbans.json")
        try:
            import time as _t
            spamguard._host_bans.record(
                "203.0.113.50", "reason", 7, "badterm", "content", now=_t.time(),
                network="libera", channel="#windrop")
            status, body = _raw_request("GET", "/panel/controls/hostbans", self._auth_headers())
            page = body.decode("utf-8")
            self.assertEqual(status, 200)
            self.assertIn("203.0.113.50", page)
            self.assertIn("libera/#windrop", page)

            token = self._get_token("/panel/controls/hostbans")
            status, _ = self._post("/panel/controls/hostbans/remove",
                                    {"host": "203.0.113.50", "csrf": token})
            self.assertEqual(status, 303)
            self.assertEqual(spamguard.web_hostbans(), [])

            # Already gone (removed elsewhere after the page loaded): a flash, not an error.
            spamguard._host_bans.record(
                "203.0.113.50", "reason", 7, "badterm", "content", now=_t.time())
            token = self._get_token("/panel/controls/hostbans")
            spamguard._host_bans.remove("203.0.113.50")
            status, _ = self._post("/panel/controls/hostbans/remove",
                                    {"host": "203.0.113.50", "csrf": token})
            self.assertEqual(status, 303)

            status, _ = self._post("/panel/controls/hostbans/remove",
                                    {"host": "203.0.113.50", "csrf": "bad"})
            self.assertEqual(status, 303)
        finally:
            spamguard._host_bans = original

    def test_term_preview_page(self):
        import datetime
        import tempfile
        self.assertNotError("config plugins.WebPanel.enable True")
        today = datetime.date.today().isoformat()
        log_root = Path(tempfile.mkdtemp())
        (log_root / "libera" / "#windrop").mkdir(parents=True)
        node = conf.supybot.plugins.WebPanel.channelLogDir
        original_dir = node()
        node.setValue(str(log_root))
        try:
            self._term_preview_checks(log_root, today)
        finally:
            node.setValue(original_dir)

    def _term_preview_checks(self, log_root, today):
        (log_root / "libera" / "#windrop" / f"#windrop.{today}.log").write_text(
            f"{today}T10:00:05  <spammer> Hi Guys! It's Madeleine Czura! call me\n"
            f"{today}T10:01:00  <alice> hello everyone\n")
        status, body = _raw_request(
            "GET", "/panel/controls/terms/preview?category=word&text=czura&days=7",
            self._auth_headers())
        page = body.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertIn("would have hit", page)
        self.assertIn("spammer", page)
        self.assertNotIn("alice", page)
        self.assertIn("Add this term", page)

        status, body = _raw_request(
            "GET", "/panel/controls/terms/preview?category=word&text=nothinghere",
            self._auth_headers())
        self.assertIn("No hits", body.decode("utf-8"))

        # A hostile term is escaped, never reflected raw.
        status, body = _raw_request(
            "GET", "/panel/controls/terms/preview?category=word&text=%3Cscript%3Ex",
            self._auth_headers())
        self.assertNotIn(b"<script>", body)

        status, body = _raw_request(
            "GET", "/panel/controls/terms/preview?category=realname&text=x",
            self._auth_headers())
        self.assertIn("realnames", body.decode("utf-8"))

    def test_ignore_list_target_both_spamguard_and_shild(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        shild_list = conf.supybot.plugins.Shild.ignoreList
        sg_list = conf.supybot.plugins.SpamGuard.protection.ignoreHosts
        sg_list.setValue([])
        try:
            token = self._get_token("/panel/controls")
            status, _ = self._post(
                "/panel/controls/ignore",
                {"action": "add", "host": "203.0.113.7", "target": "both", "csrf": token})
            self.assertEqual(status, 303)
            self.assertIn("203.0.113.7", shild_list())
            self.assertIn("203.0.113.7", sg_list())

            token = self._get_token("/panel/controls")
            status, _ = self._post(
                "/panel/controls/ignore",
                {"action": "add", "host": "203.0.113.8", "target": "spamguard", "csrf": token})
            self.assertEqual(status, 303)
            self.assertIn("203.0.113.8", sg_list())
            self.assertNotIn("203.0.113.8", shild_list())

            # Removing from one list leaves the other alone.
            token = self._get_token("/panel/controls")
            self._post(
                "/panel/controls/ignore",
                {"action": "remove", "host": "203.0.113.7", "target": "spamguard",
                 "csrf": token})
            self.assertNotIn("203.0.113.7", sg_list())
            self.assertIn("203.0.113.7", shild_list())

            # An unknown target changes nothing.
            token = self._get_token("/panel/controls")
            status, _ = self._post(
                "/panel/controls/ignore",
                {"action": "add", "host": "203.0.113.9", "target": "nope", "csrf": token})
            self.assertEqual(status, 303)
            self.assertNotIn("203.0.113.9", shild_list())
            self.assertNotIn("203.0.113.9", sg_list())

            # The controls page lists both.
            status, body = _raw_request("GET", "/panel/controls", self._auth_headers())
            self.assertEqual(status, 200)
            page = body.decode("utf-8")
            self.assertIn("SpamGuard ignore list", page)
            self.assertIn("203.0.113.8", page)
        finally:
            sg_list.setValue([])
            shild_list.setValue([])

    def test_channel_toggle_writes(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        shild = self.irc.getCallback("Shild")

        # Deliberately a network/channel Shild has NEVER processed a real
        # event for (self.channel/"test" doesn't work for this half --
        # ChannelPluginTestCase's own setUp already made Shild's doJoin
        # hook read `enabled` for that exact pair via registryValue(),
        # which -- via getSpecific()'s own node-creating side effect --
        # already warms it through completely ordinary operation, before
        # this test's own run_controls_warm() ever runs). The write must
        # be refused (channel_not_ready) here, never silently create a
        # registry node from the HTTP thread.
        fresh_path = "/panel/controls/channel/fakenet/" + urllib.parse.quote("#neverwarmed", safe="")
        # Can't use _get_token(fresh_path) here -- since EVERY toggle is
        # unready for a genuinely fresh channel, the rendered page has
        # zero <form> elements and therefore no CSRF token anywhere in
        # it (correct: there's nothing submittable on this specific page
        # state). Mint a token directly via the real signer instead, the
        # same way a form WOULD carry one if any toggle happened to be
        # ready -- this keeps the assertion about channel_nodes_ready's
        # own refusal, not about token availability.
        cb = self.irc.getCallback("WebPanel")._callback
        token = cb._csrf.issue("controls-channel:fakenet:#neverwarmed")
        # Compare before/after rather than asserting a specific boolean:
        # the GENERIC (never-channel-set) default this inherits from is
        # itself a global value another test elsewhere in this same
        # process may have left at False via a bare `@config
        # plugins.Shild.enabled False` (the exact cross-test state-leak
        # class documented repeatedly throughout this codebase) -- the
        # actual property under test is "the write was refused", not
        # "the value happens to be True".
        before = shild.registryValue("enabled", "#neverwarmed", "fakenet")
        status, _ = self._post(
            fresh_path,
            {"key": "shild_enabled", "value": str(not before).lower(), "csrf": token})
        self.assertEqual(status, 303)
        after = shild.registryValue("enabled", "#neverwarmed", "fakenet")
        self.assertEqual(before, after,
                          "an unwarmed channel's toggle must be left completely unchanged")

        path = "/panel/controls/channel/test/" + urllib.parse.quote(self.channel, safe="")
        cb.run_controls_warm()
        self.assertIn(("test", self.channel), cb._controls_channels)

        token = self._get_token(path)
        status, _ = self._post(
            path, {"key": "shild_enabled", "value": "false", "csrf": token})
        self.assertEqual(status, 303)
        self.assertFalse(shild.registryValue("enabled", self.channel, "test"))

    def test_term_writes(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        spamguard = self.irc.getCallback("SpamGuard")

        # Round trip: add then remove a plain word term.
        token = self._get_token("/panel/controls/terms")
        status, _ = self._post(
            "/panel/controls/terms/add",
            {"category": "word", "text": "TestSpamWord", "csrf": token})
        self.assertEqual(status, 303)
        self.assertEqual(len(spamguard.all_terms()), 1)
        term = spamguard.all_terms()[0]
        self.assertEqual(term.text, "TestSpamWord")

        token = self._get_token("/panel/controls/terms")
        status, _ = self._post(
            "/panel/controls/terms/remove",
            {"term_id": str(term.id), "csrf": token})
        self.assertEqual(status, 303)
        self.assertEqual(spamguard.all_terms(), [])

        # A catastrophic-backtracking pattern is refused, not stored.
        token = self._get_token("/panel/controls/terms")
        status, _ = self._post(
            "/panel/controls/terms/add",
            {"category": "pattern", "text": "(a+)+", "csrf": token})
        self.assertEqual(status, 303)
        self.assertEqual(spamguard.all_terms(), [])

        # A "black" add responds immediately (never blocks on the sweep)
        # and schedules the fire-and-forget main-thread sweep.
        token = self._get_token("/panel/controls/terms")
        status, _ = self._post(
            "/panel/controls/terms/add",
            {"category": "black", "text": "evilnick", "csrf": token})
        self.assertEqual(status, 303)
        self.assertEqual(len(spamguard.all_terms()), 1)
        import supybot.schedule as schedule
        self.assertTrue(
            any(name.startswith("webpanelBlackSweep-") for name in schedule.schedule.events),
            "expected a scheduled black-sweep event to be pending")

    def test_controls_degrade_gracefully_when_spamguard_unloaded(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        token = self._get_token("/panel/controls/terms")
        self.assertNotError("unload SpamGuard")

        status, body = _raw_request("GET", "/panel/controls/terms", self._auth_headers())
        self.assertEqual(status, 200)
        self.assertIn(b"isn&#x27;t loaded", body)  # render.controls_unavailable's own wording

        status, _ = self._post(
            "/panel/controls/terms/add",
            {"category": "word", "text": "x", "csrf": token})
        self.assertEqual(status, 303)  # never a 500 -- degrades to a flash error instead

    # ---- settings editor (/panel/settings, 2026-12-04) ----

    def test_settings_page_reads_and_shows_not_loaded(self):
        self.assertNotError("config plugins.WebPanel.enable True")
        status, body = _raw_request("GET", "/panel/settings", self._auth_headers())
        self.assertEqual(status, 200)
        page = body.decode("utf-8")
        # Loaded plugins (this class loads WebPanel/Shild/SpamGuard) show
        # their allowlisted settings with current values.
        self.assertIn("SpamGuard", page)
        self.assertIn("Shild", page)
        self.assertIn("host-ban auto-reban", page)
        self.assertIn("observe-only channels", page)
        # Plugins this class does NOT load render "not loaded" and no
        # form for their section.
        self.assertIn("RaidMode", page)
        self.assertIn("Watchdog", page)
        self.assertIn("UndernetX", page)
        raid_idx = page.index("<h2>RaidMode</h2>")
        watchdog_idx = page.index("<h2>Watchdog</h2>")
        self.assertIn("not loaded", page[raid_idx:watchdog_idx])
        # Every rendered form posts to the one settings route and carries
        # a CSRF token -- never a registry path in the key field.
        self.assertIn("/panel/controls/settings/set", page)
        self.assertIn("Save", page)
        for m in re.finditer(r'name="key" value="([^"]+)"', page):
            self.assertNotIn(".", m.group(1))
            self.assertNotIn("/", m.group(1))

    def test_settings_write_roundtrip_is_audited(self):
        node = conf.supybot.plugins.WebPanel.historyMaxRows
        original = node()
        audit_path = Path(self._tmpdir) / "audit.jsonl"
        orig_audit = conf.supybot.plugins.WebPanel.auditPath()
        conf.supybot.plugins.WebPanel.auditPath.setValue(str(audit_path))
        try:
            self.assertNotError("config plugins.WebPanel.enable True")
            token = self._get_token("/panel/settings")
            status, _ = self._post(
                "/panel/controls/settings/set",
                {"key": "webpanel_history_max_rows", "value": "250",
                 "csrf": token})
            self.assertEqual(status, 303)
            self.assertEqual(node(), 250)
            # The node parsed through its own registry type -- an int,
            # not the string "250".
            self.assertIsInstance(node(), int)

            entries = [json.loads(l) for l in audit_path.read_text().splitlines()]
            settings_entries = [e for e in entries if e["action"] == "settings_set"]
            self.assertEqual(len(settings_entries), 1)
            detail = settings_entries[0]["detail"]
            self.assertEqual(detail["key"], "webpanel_history_max_rows")
            self.assertEqual(detail["old"], original)
            self.assertEqual(detail["new"], 250)
        finally:
            node.setValue(original)
            conf.supybot.plugins.WebPanel.auditPath.setValue(orig_audit)

    def test_settings_write_channels_list_roundtrip(self):
        node = conf.supybot.plugins.Shild.protection.observeOnlyChannels
        original = list(node())
        try:
            self.assertNotError("config plugins.WebPanel.enable True")
            token = self._get_token("/panel/settings")
            status, _ = self._post(
                "/panel/controls/settings/set",
                {"key": "shild_observe_only_channels",
                 "value": "libera/#watch1 undernet/#watch2", "csrf": token})
            self.assertEqual(status, 303)
            self.assertEqual(sorted(node()), ["libera/#watch1", "undernet/#watch2"])
        finally:
            node.setValue(original)

    def test_settings_invalid_write_changes_nothing(self):
        node = conf.supybot.plugins.WebPanel.historyMaxRows
        original = node()
        self.assertNotError("config plugins.WebPanel.enable True")
        token = self._get_token("/panel/settings")
        for bad in ("abc", "0", "-3", "1.5", ""):
            status, _ = self._post(
                "/panel/controls/settings/set",
                {"key": "webpanel_history_max_rows", "value": bad,
                 "csrf": token})
            self.assertEqual(status, 303)
            self.assertEqual(node(), original, f"value {bad!r} must not be stored")
        # A bad list entry is rejected the same way.
        chan_node = conf.supybot.plugins.Shild.protection.observeOnlyChannels
        chan_orig = list(chan_node())
        status, _ = self._post(
            "/panel/controls/settings/set",
            {"key": "shild_observe_only_channels",
             "value": "libera/#ok notachannel", "csrf": token})
        self.assertEqual(status, 303)
        self.assertEqual(list(chan_node()), chan_orig)

    def test_settings_risky_write_requires_confirmation(self):
        node = conf.supybot.plugins.SpamGuard.hostBanAutoRebanEnabled
        original = node()
        self.assertFalse(original)  # registered default is the safe one
        try:
            self.assertNotError("config plugins.WebPanel.enable True")
            token = self._get_token("/panel/settings")
            # The risky direction (arming auto-reban) without the
            # confirmation checkbox is refused and changes nothing.
            status, _ = self._post(
                "/panel/controls/settings/set",
                {"key": "spamguard_host_ban_auto_reban", "value": "true",
                 "csrf": token})
            self.assertEqual(status, 303)
            self.assertFalse(node(),
                             "auto-reban must NOT arm without confirmation")
            # With confirmation it goes through.
            token = self._get_token("/panel/settings")
            status, _ = self._post(
                "/panel/controls/settings/set",
                {"key": "spamguard_host_ban_auto_reban", "value": "true",
                 "csrf": token, "confirm": "1"})
            self.assertEqual(status, 303)
            self.assertTrue(node())
            # The safe direction back needs no confirmation.
            token = self._get_token("/panel/settings")
            status, _ = self._post(
                "/panel/controls/settings/set",
                {"key": "spamguard_host_ban_auto_reban", "value": "false",
                 "csrf": token})
            self.assertEqual(status, 303)
            self.assertFalse(node())
        finally:
            node.setValue(original)

    def test_settings_unallowlisted_key_refused(self):
        # The whole point of the allowlist: a registry path (or any
        # other key shape) in the `key` field must never reach a write.
        killswitch = conf.supybot.plugins.Shild.protection.killSwitch
        original = killswitch()
        self.assertNotError("config plugins.WebPanel.enable True")
        token = self._get_token("/panel/settings")
        for bad_key in ("protection.killSwitch",
                        "plugins.Shild.protection.killSwitch",
                        "shild_kill_switch",   # a controls.py key, wrong table
                        "ollama.url", "", "../etc/passwd"):
            status, _ = self._post(
                "/panel/controls/settings/set",
                {"key": bad_key, "value": "false", "csrf": token})
            self.assertEqual(status, 303)
            self.assertEqual(killswitch(), original,
                             f"key {bad_key!r} must never write the kill switch")
        # And a key for a plugin this class doesn't load is refused too.
        status, _ = self._post(
            "/panel/controls/settings/set",
            {"key": "raidmode_observe_only", "value": "false",
             "csrf": token, "confirm": "1"})
        self.assertEqual(status, 303)

    def test_announce_global_and_one_network_changes(self):
        """2026-12-04: every successful write is announced once in IRC.
        A GLOBAL change (kill switch) lands in the network's report
        channel; a change scoped to a DIFFERENT network lands nowhere;
        one scoped to THIS network lands in the same report channel.
        The report channel is Shild's relayChannel for the network,
        falling back to SpamGuard's when Shild's is empty."""
        import supybot.schedule as sched
        from supybot.irclib import ChannelState
        self.assertNotError("config plugins.WebPanel.enable True")
        # Flush any announce events earlier tests in this class left
        # pending BEFORE the report channel exists -- they no-op anyway
        # (nothing to send to), and this keeps their stray [panel]
        # lines out of this test's takeMsg() assertions.
        sched.run()

        relay = "#panelrelay"
        shild_relay = conf.supybot.plugins.Shild.relayChannel
        spamguard_relay = conf.supybot.plugins.SpamGuard.relayChannel
        orig_shild = shild_relay.getSpecific(network=self.irc.network)()
        orig_sg = spamguard_relay.getSpecific(network=self.irc.network)()
        state = ChannelState()
        self.irc.state.channels[relay] = state
        orig_after_connect = self.irc.afterConnect
        self.irc.afterConnect = True
        try:
            while self.irc.takeMsg() is not None:
                pass

            def pump():
                sched.run()
                sent = []
                while (m := self.irc.takeMsg()) is not None:
                    sent.append(m)
                return [m for m in sent
                        if m.command == "PRIVMSG" and m.args[0] == relay]

            # 1. Global change -> Shild's relayChannel for "test".
            shild_relay.get(":" + self.irc.network).setValue(relay)
            spamguard_relay.get(":" + self.irc.network).setValue("")
            token = self._get_token("/panel/controls")
            status, _ = self._post(
                "/panel/controls/killswitch",
                {"key": "shild_kill_switch", "value": "false",
                 "csrf": token, "confirm": "1"})
            self.assertEqual(status, 303)
            msgs = pump()
            self.assertEqual(len(msgs), 1, f"expected one announcement, got {msgs!r}")
            self.assertIn("[panel]", msgs[0].args[1])
            self.assertIn("kill switch", msgs[0].args[1])
            # Re-arm so later assertions aren't polluted by state.
            token = self._get_token("/panel/controls")
            self._post("/panel/controls/killswitch",
                       {"key": "shild_kill_switch", "value": "true",
                        "csrf": token})
            pump()

            # 2. One-network change scoped to a network that ISN'T
            # connected -> nothing is sent anywhere.
            token = self._get_token("/panel/settings")
            status, _ = self._post(
                "/panel/controls/settings/set",
                {"key": "shild_observe_only_channels",
                 "value": "othernet/#only", "csrf": token})
            self.assertEqual(status, 303)
            self.assertEqual(pump(), [])

            # 3. Same setting scoped to THIS network -> announced in the
            # report channel, old -> new values included. confirm=1:
            # dropping othernet/#only is the risky removal direction
            # (observe-only lists re-arm enforcement on removal).
            token = self._get_token("/panel/settings")
            status, _ = self._post(
                "/panel/controls/settings/set",
                {"key": "shild_observe_only_channels",
                 "value": "test/#only", "csrf": token, "confirm": "1"})
            self.assertEqual(status, 303)
            msgs = pump()
            self.assertEqual(len(msgs), 1)
            self.assertIn("[panel]", msgs[0].args[1])
            self.assertIn("observe-only", msgs[0].args[1])
            self.assertIn("othernet/#only -> test/#only", msgs[0].args[1])
            # Restore the setting itself (PluginTestCase only restores
            # the class `config` dict, not direct POST writes).
            node = conf.supybot.plugins.Shild.protection.observeOnlyChannels
            node.setValue([])

            # 4. Shild's relayChannel empty -> SpamGuard's is used.
            shild_relay.get(":" + self.irc.network).setValue("")
            spamguard_relay.get(":" + self.irc.network).setValue(relay)
            token = self._get_token("/panel/controls")
            status, _ = self._post(
                "/panel/controls/killswitch",
                {"key": "spamguard_kill_switch", "value": "false",
                 "csrf": token, "confirm": "1"})
            self.assertEqual(status, 303)
            msgs = pump()
            self.assertEqual(len(msgs), 1)
            self.assertIn("SpamGuard", msgs[0].args[1])
            conf.supybot.plugins.SpamGuard.protection.killSwitch.setValue(True)
            pump()
        finally:
            shild_relay.get(":" + self.irc.network).setValue(orig_shild)
            spamguard_relay.get(":" + self.irc.network).setValue(orig_sg)
            conf.supybot.plugins.Shild.protection.observeOnlyChannels.setValue([])
            conf.supybot.plugins.Shild.protection.killSwitch.setValue(True)
            conf.supybot.plugins.SpamGuard.protection.killSwitch.setValue(True)
            self.irc.state.channels.pop(relay, None)
            self.irc.afterConnect = orig_after_connect

    def test_daily_summary_posts_once_per_day(self):
        """2026-12-04: the once-a-day per-network summary reads the four
        JSONL logs on a worker thread, posts one "[daily] ..." line to the
        network's report channel, persists the sent date, and does NOT
        post again on a second tick the same day."""
        import supybot.schedule as sched
        from supybot.irclib import ChannelState

        now = time.time()
        relay = "#panelrelay"
        tmp = Path(self._tmpdir)
        shadow_path = tmp / "daily_shadow.jsonl"
        sg_path = tmp / "daily_spamguard.jsonl"
        enf_path = tmp / "daily_enf.jsonl"
        sil_path = tmp / "daily_sil.jsonl"
        state_path = tmp / "daily_state.json"

        def rec(ts, source, **kw):
            r = {"ts": ts, "network": "test", "source": source}
            r.update(kw)
            return r

        with open(shadow_path, "w") as f:
            for _ in range(3):
                f.write(json.dumps(rec(now - 60, "limnoria-shadow",
                                      event_type="join",
                                      fused={"action": "allow",
                                             "source": "classifier"})) + "\n")
        with open(sg_path, "w") as f:
            f.write(json.dumps(rec(now - 60, "limnoria-spamguard",
                                   outcome="enforced")) + "\n")
        with open(enf_path, "w") as f:
            f.write(json.dumps(rec(now - 60, "limnoria-shild-enforcement")) + "\n")
        with open(sil_path, "w") as f:
            f.write(json.dumps(rec(now - 60, "limnoria-shild-silence")) + "\n")

        web = conf.supybot.plugins.WebPanel
        shild = conf.supybot.plugins.Shild
        sg = conf.supybot.plugins.SpamGuard
        orig = {
            "shadow": web.shadowDataPath(),
            "sglog": sg.logPath(),
            "enf": shild.enforcementLogPath(),
            "sil": shild.silenceLogPath(),
            "state": web.dailySummaryStatePath(),
            "hour": web.dailySummaryHour(),
        }
        shild_relay = shild.relayChannel
        spamguard_relay = sg.relayChannel
        orig_shild_relay = shild_relay.getSpecific(network=self.irc.network)()
        orig_sg_relay = spamguard_relay.getSpecific(network=self.irc.network)()
        state = ChannelState()
        self.irc.state.channels[relay] = state
        orig_after_connect = self.irc.afterConnect
        self.irc.afterConnect = True
        cb = self.irc.getCallback("WebPanel")
        try:
            web.shadowDataPath.setValue(str(shadow_path))
            sg.logPath.setValue(str(sg_path))
            shild.enforcementLogPath.setValue(str(enf_path))
            shild.silenceLogPath.setValue(str(sil_path))
            web.dailySummaryStatePath.setValue(str(state_path))
            web.dailySummaryHour.setValue(time.localtime().tm_hour)
            web.dailySummaryEnabled.setValue(True)
            shild_relay.get(":" + self.irc.network).setValue(relay)
            spamguard_relay.get(":" + self.irc.network).setValue("")
            cb._daily_summary_sent.clear()
            while self.irc.takeMsg() is not None:
                pass

            def daily_msgs():
                sched.run()
                return [m for m in iter(self.irc.takeMsg, None)
                        if m.command == "PRIVMSG" and m.args[0] == relay
                        and "[daily]" in m.args[1]]

            # First tick: worker thread reads the logs, schedules the
            # send back on the main thread -- poll until it lands.
            cb._daily_summary_tick()
            msgs = []
            for _ in range(200):
                msgs = daily_msgs()
                if msgs:
                    break
                time.sleep(0.05)
            self.assertTrue(msgs, "no [daily] summary was posted")
            self.assertIn("3 joins evaluated", msgs[0].args[1])
            self.assertIn("1 warning", msgs[0].args[1])
            self.assertIn("1 Shild ban", msgs[0].args[1])
            self.assertIn("1 SpamGuard ban", msgs[0].args[1])
            self.assertEqual(len(msgs), 1)  # counts only -> one line

            # Second tick the same day: already sent -> nothing more,
            # and no second worker scan.
            cb._daily_summary_tick()
            time.sleep(0.2)
            sched.run()
            self.assertEqual(daily_msgs(), [])

            # The sent date persisted for restart/reload survival.
            saved = json.loads(state_path.read_text())
            self.assertEqual(saved["sent"].get(self.irc.network),
                             time.strftime("%Y-%m-%d"))
        finally:
            web.shadowDataPath.setValue(orig["shadow"])
            sg.logPath.setValue(orig["sglog"])
            shild.enforcementLogPath.setValue(orig["enf"])
            shild.silenceLogPath.setValue(orig["sil"])
            web.dailySummaryStatePath.setValue(orig["state"])
            web.dailySummaryHour.setValue(orig["hour"])
            shild_relay.get(":" + self.irc.network).setValue(orig_shild_relay)
            spamguard_relay.get(":" + self.irc.network).setValue(orig_sg_relay)
            self.irc.state.channels.pop(relay, None)
            self.irc.afterConnect = orig_after_connect

    def test_settings_bad_csrf_changes_nothing(self):
        node = conf.supybot.plugins.WebPanel.historyMaxRows
        original = node()
        self.assertNotError("config plugins.WebPanel.enable True")
        status, _ = self._post(
            "/panel/controls/settings/set",
            {"key": "webpanel_history_max_rows", "value": "999",
             "csrf": "garbage"})
        self.assertEqual(status, 303)
        self.assertEqual(node(), original)


class WebPanelControlsAllowlistPathsTestCase(ChannelPluginTestCase):
    """Regression, found via a post-ship code review (2026-08-24):
    nothing previously resolved EVERY entry in controls.GLOBAL_SWITCHES/
    CHANNEL_TOGGLES against the REAL Limnoria registry tree -- a typo'd
    `path` tuple (e.g. a wrong attribute name) would silently never be
    caught by any existing test, and would only surface live as an
    unhandled NonExistentRegistryEntry the first time an admin tried to
    toggle that specific value -- swallowed by supybot's own request
    firewall in production (doGetOrHead has no explicit try/except of
    its own, unlike doPost), so the failure mode would be a silent no-op
    with no clear error, not a crash. Loads all four plugins the
    allowlist spans (Shild/SpamGuard/UndernetX plus WebPanel itself,
    matching the combo Shild.test.py's own ShildXFallbackTestCase
    already uses) purely to exercise real, live-registered config trees
    -- no HTTP requests are made in this class at all.
    """
    plugins = ("WebPanel", "Shild", "SpamGuard", "UndernetX")

    @staticmethod
    def _resolve(plugin_name: str, path):
        # Deliberately mirrors http.py's WebPanelCallback._resolve_toggle_node
        # exactly, rather than reaching into a live WebPanelCallback instance
        # (which only exists once the panel is actually enabled/hooked) --
        # this test only cares whether the registry PATHS themselves are
        # real, not about exercising the HTTP layer at all.
        group = getattr(conf.supybot.plugins, plugin_name, None)
        if group is None:
            return None
        node = group
        for part in path:
            node = node.get(part)
        return node

    def test_every_allowlisted_path_resolves_against_the_real_registry(self):
        for switch in controls.GLOBAL_SWITCHES:
            node = self._resolve(switch.plugin, switch.path)
            self.assertIsNotNone(
                node, f"{switch.key}: plugin group {switch.plugin} not found")
            # Must not raise, and must return a real bool -- proves every
            # hop in `path` is a genuinely registered group/value, not a
            # typo that `.get()`'s own supplyDefault fallback happens to
            # swallow into something silently wrong.
            self.assertIn(node(), (True, False), f"{switch.key}: not a real Boolean value")

        for toggle in controls.CHANNEL_TOGGLES:
            node = self._resolve(toggle.plugin, toggle.path)
            self.assertIsNotNone(
                node, f"{toggle.key}: plugin group {toggle.plugin} not found")
            self.assertIn(node(), (True, False), f"{toggle.key}: not a real Boolean value")
