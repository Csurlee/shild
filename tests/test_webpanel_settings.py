"""Pure unit tests for plugins/WebPanel/settings.py (and its render.py
page) -- no supybot import, no IRC harness. Written as
unittest.TestCase (not bare pytest functions) because the project venv
has no pytest installed; unittest runs anywhere and pytest collects
unittest.TestCase too, so this file works under both -- same convention
as tests/test_watchdog_checks.py.

The load-bearing assertions here are the allowlist pins: exactly which
keys exist, that none of them is a credential/path/secret-shaped
registry value, and which directions are marked risky. A future edit
that adds a permissive validator or a sensitive path must fail loudly.
"""
import unittest

from plugins.WebPanel import render, settings
from plugins.WebPanel.settings import (
    SETTINGS,
    Setting,
    audit_value,
    canonical_current,
    display_value,
    needs_confirmation,
    plugins_in_order,
    resolve_node,
    setting_by_key,
)


def by_key(key):
    s = setting_by_key(key)
    assert s is not None, f"missing allowlist entry {key}"
    return s


class ValidatorsTest(unittest.TestCase):
    """Every validator: good input canonicalizes, bad input is None
    (reject -> nothing changes)."""

    # -- bool: ONLY true/false, nothing else --------------------------

    def test_bool_accepts_true_false_any_case(self):
        for raw, want in (("true", "true"), ("True", "true"),
                          (" FALSE ", "false"), ("false", "false")):
            self.assertEqual(by_key("spamguard_exempt_registered")
                             .validator(raw), want)

    def test_bool_rejects_everything_else(self):
        v = by_key("spamguard_exempt_registered").validator
        for raw in ("1", "0", "yes", "no", "on", "off", "toggle", "", "  ",
                    "maybe", "2", None):
            self.assertIsNone(v(raw), raw)

    # -- positive int --------------------------------------------------

    def test_positive_int_accepts_and_canonicalizes(self):
        v = by_key("webpanel_history_max_rows").validator
        self.assertEqual(v("250"), "250")
        self.assertEqual(v(" 42 "), "42")
        self.assertEqual(v("007"), "7")

    def test_positive_int_rejects_bad_input(self):
        v = by_key("webpanel_history_max_rows").validator
        for raw in ("0", "-5", "abc", "1.5", "1e3", "", "  ", None,
                    "99999999999"):
            self.assertIsNone(v(raw), raw)

    # -- non-negative int ----------------------------------------------

    def test_nonnegative_int_accepts_zero(self):
        v = by_key("spamguard_relay_repeat_suppress_secs").validator
        self.assertEqual(v("0"), "0")
        self.assertEqual(v("300"), "300")
        self.assertIsNone(v("-1"))

    # -- channels list --------------------------------------------------

    def test_channels_accepts_valid_entries(self):
        v = by_key("spamguard_observe_only_channels").validator
        self.assertEqual(v("libera/#windrop undernet/#windrop"),
                         "libera/#windrop undernet/#windrop")
        self.assertEqual(v("test/&chan"), "test/&chan")
        self.assertEqual(v("  libera/#a   undernet/#b  "),
                         "libera/#a undernet/#b")

    def test_channels_empty_clears(self):
        v = by_key("shild_observe_only_channels").validator
        self.assertEqual(v(""), "")
        self.assertEqual(v("   "), "")

    def test_channels_rejects_bad_entries(self):
        v = by_key("watchdog_expected_channels").validator
        for raw in ("#windrop",                    # no network/
                    "libera/windrop",               # channel missing #/&
                    "libera/#a extra/#b/#c",        # second slash in entry
                    "libera/#a\tbad",                # tab is whitespace-split ok? no: tab splits
                    "a" * 101,                       # overlong single token
                    "libera/" + "x" * 200,           # overlong entry
                    None):
            # Note: "libera/#a\tbad" splits on the tab into two entries,
            # "bad" lacks the #/& so it must still be rejected.
            self.assertIsNone(v(raw), raw)

    def test_channels_rejects_over_50_entries(self):
        v = by_key("raidmode_channels").validator
        raw = " ".join(f"net{i%9}/#c{i}" for i in range(51))
        self.assertIsNone(v(raw))
        raw50 = " ".join(f"net{i%9}/#c{i}" for i in range(50))
        self.assertIsNotNone(v(raw50))

    # -- target: single network/#channel or empty ------------------------

    def test_target_accepts_single_or_empty(self):
        v = by_key("raidmode_report_target").validator
        self.assertEqual(v("libera/#alerts"), "libera/#alerts")
        self.assertEqual(v(""), "")
        self.assertEqual(v("   "), "")

    def test_target_rejects_multi_and_bad(self):
        v = by_key("watchdog_report_target").validator
        for raw in ("libera/#a undernet/#b", "#chan", "libera/chan",
                    "libera/#a/b", "x" * 101, None):
            self.assertIsNone(v(raw), raw)

    # -- mode strings ----------------------------------------------------

    def test_mode_on_accepts_plus_one_or_two_letters(self):
        v = by_key("raidmode_mode_on").validator
        self.assertEqual(v("+m"), "+m")
        self.assertEqual(v("+RN"), "+RN")
        self.assertEqual(v(" +i "), "+i")

    def test_mode_on_rejects_bad(self):
        v = by_key("raidmode_mode_on").validator
        for raw in ("-m", "+", "+abc", "m", "+1", "++m", "", None):
            self.assertIsNone(v(raw), raw)

    def test_mode_off_accepts_minus_one_or_two_letters(self):
        v = by_key("raidmode_mode_off").validator
        self.assertEqual(v("-m"), "-m")
        self.assertEqual(v("-RN"), "-RN")

    def test_mode_off_rejects_bad(self):
        v = by_key("raidmode_mode_off").validator
        for raw in ("+m", "-", "-abc", "", None):
            self.assertIsNone(v(raw), raw)


class AllowlistTest(unittest.TestCase):
    """The pins that keep this a hardcoded allowlist, not a generic
    registry editor."""

    EXPECTED_KEYS = {
        # SpamGuard (6)
        "spamguard_observe_only_channels", "spamguard_host_ban_watch",
        "spamguard_host_ban_auto_reban", "spamguard_host_ban_retention_days",
        "spamguard_relay_repeat_suppress_secs", "spamguard_exempt_registered",
        # Shild (1)
        "shild_observe_only_channels",
        # UndernetX (2)
        "undernetx_nick_regain_enabled", "undernetx_nick_regain_interval_secs",
        # RaidMode (8)
        "raidmode_channels", "raidmode_threshold", "raidmode_window_secs",
        "raidmode_calm_secs", "raidmode_observe_only",
        "raidmode_mode_on", "raidmode_mode_off", "raidmode_report_target",
        # Watchdog (6)
        "watchdog_check_interval_secs", "watchdog_grace_secs",
        "watchdog_max_reports_per_hour", "watchdog_expected_channels",
        "watchdog_op_channels", "watchdog_report_target",
        # WebPanel (1)
        "webpanel_history_max_rows",
    }

    def test_exactly_the_expected_entries(self):
        self.assertEqual({s.key for s in SETTINGS}, self.EXPECTED_KEYS)
        self.assertEqual(len(SETTINGS), 24)

    def test_keys_unique(self):
        keys = [s.key for s in SETTINGS]
        self.assertEqual(len(keys), len(set(keys)))

    def test_no_secrets_paths_or_private_values(self):
        # The hard rule: passwords, tokens, keys, file paths and anything
        # private are NEVER in the allowlist. Check both the key ids and
        # every path segment for the shapes those take in this codebase.
        banned_substrings = (
            "password", "passwd", "secret", "token", "api_key", "apikey",
            "path", "file", "credential", "private", "auth.",
        )
        for s in SETTINGS:
            haystack = (s.key + " " + ".".join(s.path)).lower()
            for bad in banned_substrings:
                self.assertNotIn(bad, haystack,
                                 f"{s.key} looks like it exposes {bad!r}")
            for part in s.path:
                # Registry path segments are bare identifiers -- never a
                # filesystem path, URL, or dotted file name.
                self.assertRegex(part, r"^[A-Za-z][A-Za-z0-9]*$")
                self.assertNotIn("/", part)
                self.assertNotIn(".", part)

    def test_all_paths_are_global_not_channel_scoped(self):
        # Every allowlisted path must resolve to a GLOBAL value: the
        # first segment is a plugin-level group or value name, and no
        # segment may be a channel/network qualifier (those start with
        # ':' or '#').
        for s in SETTINGS:
            for part in s.path:
                self.assertFalse(part.startswith(":"), s.key)
                self.assertFalse(part.startswith("#"), s.key)
                self.assertFalse(part.startswith("&"), s.key)

    def test_risky_flags_exactly_the_expected_ones(self):
        risky = {s.key: s.risky for s in SETTINGS if s.risky is not None}
        self.assertEqual(risky, {
            # RISKY when turned ON: arms automatic re-banning.
            "spamguard_host_ban_auto_reban": "true",
            # RISKY when turned OFF: registered users lose their exemption.
            "spamguard_exempt_registered": "false",
            # RISKY when turned OFF: observeOnly=False lets RaidMode
            # apply real channel modes during a raid.
            "raidmode_observe_only": "false",
        })

    def test_setting_by_key_roundtrip_and_miss(self):
        self.assertIs(setting_by_key("shild_observe_only_channels"),
                      by_key("shild_observe_only_channels"))
        self.assertIsNone(setting_by_key("protection.killSwitch"))
        self.assertIsNone(setting_by_key("Shild.protection.observeOnlyChannels"))
        self.assertIsNone(setting_by_key(""))
        self.assertIsNone(setting_by_key(None))

    def test_plugins_in_order_covers_all_and_dedupes(self):
        self.assertEqual(plugins_in_order(),
                         ("SpamGuard", "Shild", "UndernetX", "RaidMode",
                          "Watchdog", "WebPanel"))

    def test_reload_notes_present_where_required(self):
        self.assertTrue(by_key("undernetx_nick_regain_interval_secs").note)
        for k in ("raidmode_threshold", "raidmode_window_secs",
                  "raidmode_calm_secs"):
            self.assertTrue(by_key(k).note, k)


class NeedsConfirmationTest(unittest.TestCase):
    def test_risky_direction_requires_confirm(self):
        s = by_key("spamguard_host_ban_auto_reban")
        self.assertTrue(needs_confirmation(s, "true"))
        self.assertFalse(needs_confirmation(s, "false"))

    def test_observe_only_off_is_the_risky_direction(self):
        s = by_key("raidmode_observe_only")
        self.assertTrue(needs_confirmation(s, "false"))
        self.assertFalse(needs_confirmation(s, "true"))

    def test_non_risky_never_requires_confirm(self):
        for s in SETTINGS:
            if s.risky is None:
                for canonical in ("true", "false", "1", "", "libera/#a"):
                    self.assertFalse(needs_confirmation(s, canonical), s.key)


class FormattingTest(unittest.TestCase):
    def test_canonical_current_bool(self):
        self.assertEqual(canonical_current("bool", True), "true")
        self.assertEqual(canonical_current("bool", False), "false")

    def test_canonical_current_channels_joins(self):
        self.assertEqual(canonical_current("channels", ["a/#b", "c/#d"]),
                         "a/#b c/#d")
        self.assertEqual(canonical_current("channels", []), "")
        self.assertEqual(canonical_current("channels", None), "")

    def test_canonical_current_scalars(self):
        self.assertEqual(canonical_current("int", 42), "42")
        self.assertEqual(canonical_current("target", ""), "")
        self.assertEqual(canonical_current("mode_on", "+m"), "+m")

    def test_display_value(self):
        self.assertEqual(display_value("bool", True), "on")
        self.assertEqual(display_value("bool", False), "off")
        self.assertEqual(display_value("channels", ["a/#b"]), "a/#b")
        self.assertEqual(display_value("channels", []), "(empty)")
        self.assertEqual(display_value("int", 0), "0")
        self.assertEqual(display_value("target", ""), "(empty)")
        self.assertEqual(display_value("target", "libera/#a"), "libera/#a")

    def test_audit_value_is_json_safe(self):
        self.assertEqual(audit_value("channels", {"b/#x", "a/#y"}),
                         ["a/#y", "b/#x"])  # set -> sorted list
        self.assertEqual(audit_value("channels", ["a/#y"]), ["a/#y"])
        self.assertIs(audit_value("bool", 1), True)
        self.assertEqual(audit_value("int", 7), 7)


class ResolveNodeTest(unittest.TestCase):
    """resolve_node against fake registry-shaped objects -- never
    creates anything, returns None on any missing hop."""

    class FakeGroup:
        def __init__(self, children=None):
            self._children = children or {}

        def get(self, part):
            if part not in self._children:
                raise AttributeError(part)
            return self._children[part]

        # Real registry Groups expose children as attributes too
        # (conf.supybot.plugins.SpamGuard) -- resolve_node's first hop
        # uses getattr, so the fake must match.
        def __getattr__(self, name):
            if name.startswith("_"):
                raise AttributeError(name)
            return self.get(name)

    class FakeValue:
        def __init__(self, value):
            self._value = value

        def __call__(self):
            return self._value

    def test_resolves_two_hop_path(self):
        leaf = self.FakeValue(["libera/#a"])
        protection = self.FakeGroup({"observeOnlyChannels": leaf})
        plugin = self.FakeGroup({"protection": protection})
        root = self.FakeGroup({"SpamGuard": plugin})
        self.assertIs(resolve_node(root, "SpamGuard",
                                   ("protection", "observeOnlyChannels")), leaf)

    def test_missing_plugin_or_hop_returns_none(self):
        root = self.FakeGroup({})
        self.assertIsNone(resolve_node(root, "Nope", ("x",)))
        leaf = self.FakeValue(1)
        plugin = self.FakeGroup({"protection": self.FakeGroup({})})
        root = self.FakeGroup({"P": plugin})
        self.assertIsNone(resolve_node(root, "P", ("protection", "missing")))
        self.assertIsNone(resolve_node(root, "P", ("missing", "x")))


class RenderSettingsPageTest(unittest.TestCase):
    """Escaping + structure of render.settings_page -- the page must
    never reflect registry data raw (help text is plugin-authored but
    still goes through escape like everything else)."""

    def _group(self, loaded=True, rows=None):
        # settings_page takes an iterable of (plugin, loaded, rows)
        # group tuples -- return the whole groups argument.
        return [("SpamGuard", loaded, rows or [])]

    def _row(self, **kw):
        s = Setting(
            key=kw.get("key", "spamguard_exempt_registered"),
            plugin="SpamGuard",
            path=("exemptRegistered",),
            label=kw.get("label", "exempt"),
            kind="bool",
            validator=lambda r: "true" if r == "true" else None,
            risky=kw.get("risky"),
            note=kw.get("note", ""),
        )
        return (s, kw.get("current", "on"), kw.get("default", "on"),
                kw.get("help", "help text"), kw.get("input", "true"))

    def test_not_loaded_plugin_shows_no_form(self):
        html = render.settings_page(
            [("RaidMode", False, [])], "tok", "", True)
        text = html
        self.assertIn("RaidMode", text)
        self.assertIn("not loaded", text)
        self.assertNotIn("<form", text)
        self.assertNotIn("settings/set", text)

    def test_write_disabled_shows_values_but_no_forms(self):
        html = render.settings_page(
            self._group(rows=[self._row()]), "tok", "", False)
        self.assertIn("read-only", html)
        self.assertIn("exempt", html)
        self.assertNotIn("<form", html)

    def test_row_renders_form_with_escaped_values(self):
        evil_label = '<img src=x onerror=alert(1)>'
        evil_help = '"><script>alert(2)</script>'
        evil_input = '"><script>alert(3)</script>'
        row = self._row(label=evil_label, help=evil_help, input=evil_input)
        html = render.settings_page(
            self._group(rows=[row]), "tok", "", True)
        self.assertNotIn("<script>", html)
        self.assertNotIn("<img", html)
        self.assertIn("&lt;", html)
        self.assertIn("settings/set", html)
        self.assertIn('name="key" value="spamguard_exempt_registered"', html)

    def test_risky_setting_renders_confirm_checkbox(self):
        row = self._row(risky="true")
        html = render.settings_page(
            self._group(rows=[row]), "tok", "", True)
        self.assertIn('name="confirm"', html)
        self.assertIn("dangerous-confirm", html)

    def test_non_risky_setting_has_no_confirm_checkbox(self):
        row = self._row(risky=None)
        html = render.settings_page(
            self._group(rows=[row]), "tok", "", True)
        self.assertNotIn('name="confirm"', html)

    def test_csrf_token_is_escaped_into_form(self):
        html = render.settings_page(
            self._group(rows=[self._row()]), 'tok"onload="x', "", True)
        self.assertIn("csrf", html)
        self.assertNotIn('value="tok"onload', html)

    def test_note_rendered_when_present(self):
        row = self._row(note="Applies after reload.")
        html = render.settings_page(
            self._group(rows=[row]), "tok", "", True)
        self.assertIn("Applies after reload.", html)


if __name__ == "__main__":
    unittest.main()


def test_removing_an_observe_only_channel_needs_confirmation():
    from plugins.WebPanel import settings
    for key in ("spamguard_observe_only_channels", "shild_observe_only_channels"):
        s = settings.setting_by_key(key)
        current = ["undernet/#erdely", "libera/#eq"]
        assert settings.needs_confirmation(s, "undernet/#erdely", current)      # one removed
        assert settings.needs_confirmation(s, "", current)                      # all removed
        assert not settings.needs_confirmation(s, "undernet/#ERDELY libera/#eq libera/#x", current)
        assert not settings.needs_confirmation(s, "libera/#new", [])            # only adding


def test_turning_off_the_registered_user_exemption_needs_confirmation():
    from plugins.WebPanel import settings
    s = settings.setting_by_key("spamguard_exempt_registered")
    assert settings.needs_confirmation(s, "false", True)
    assert not settings.needs_confirmation(s, "true", False)
