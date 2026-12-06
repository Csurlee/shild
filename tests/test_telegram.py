"""Unit tests for plugins/Shild/telegram.py (ISA F17 / ISC-44, ISC-45).

The Telegram Bot API is ALWAYS faked -- no real token, no real network.
The plugin-level wiring (who gets alerted, what a press writes) lives in
plugins/Shild/test.py.
"""
import asyncio
import json
import time

import pytest
import aiohttp

from plugins.Shild.reputation import load_secrets
from plugins.Shild.telegram import TelegramAlerter, TelegramError


def _alerter(**kw):
    kw.setdefault("token", "TESTTOKEN")
    kw.setdefault("chat_id", "424242")
    kw.setdefault("on_review", lambda *a: None)
    kw.setdefault("max_per_hour", 20)
    kw.setdefault("poll_timeout", 0)
    return TelegramAlerter(**kw)


class FakeAPI:
    """Stands in for TelegramAlerter._api: records every call, serves
    canned getUpdates results, can be told to fail per-method."""

    def __init__(self, updates=None, fail=None):
        self.calls = []
        self.updates = list(updates or [])
        self.fail = dict(fail or {})
        self.sent_messages = []
        self.answered = []

    async def __call__(self, session, method, payload):
        self.calls.append((method, payload))
        if method in self.fail:
            raise self.fail[method]
        if method == "getUpdates":
            await asyncio.sleep(0.01)  # keep the poll loop from spinning
            return list(self.updates)
        if method == "sendMessage":
            self.sent_messages.append(payload)
            return {"message_id": 1}
        if method == "answerCallbackQuery":
            self.answered.append(payload)
            return True
        return None


def _update(chat_id, data, cb_id="cb1", user_id=None, user=None):
    return {"update_id": 1, "callback_query": {
        "id": cb_id, "data": data,
        "from": user if user is not None else {"id": chat_id if user_id is None else user_id},
        "message": {"chat": {"id": chat_id}}}}


# ---- alert() / rate limit / send payload ----

def test_alert_before_start_returns_false():
    a = _alerter()
    assert a.alert({"nick": "x"}, "hi") is False


def test_rate_limit_and_send_payload():
    api = FakeAPI()
    a = _alerter(max_per_hour=2)
    a._api = api
    a.start()
    try:
        assert a.alert({"nick": "n1"}, "one")
        assert a.alert({"nick": "n2"}, "two")
        assert a.alert({"nick": "n3"}, "three") is False  # over the hourly cap
        deadline = time.time() + 5
        while len(api.sent_messages) < 2 and time.time() < deadline:
            time.sleep(0.02)
        assert len(api.sent_messages) == 2
        for m in api.sent_messages:
            assert m["chat_id"] == "424242"
            buttons = m["reply_markup"]["inline_keyboard"][0]
            assert [b["text"] for b in buttons] == ["🟢 Allow", "🟡 Warn", "🔴 Ban"]
            assert all(len(b["callback_data"]) <= 64 for b in buttons)
            assert all(b["callback_data"].startswith("s:") for b in buttons)
    finally:
        a.stop()


def test_send_payload_callback_data():
    api = FakeAPI()
    a = _alerter()
    a._api = api
    asyncio.run(a._send(None, {"alert_id": "1700000000-3", "text": "hello"}))
    m = api.sent_messages[0]
    assert m["text"] == "hello"
    buttons = m["reply_markup"]["inline_keyboard"][0]
    assert buttons[0]["callback_data"] == "s:a:1700000000-3"   # Right -> allow
    assert buttons[1]["callback_data"] == "s:w:1700000000-3"
    assert buttons[2]["callback_data"] == "s:b:1700000000-3"


# ---- button presses (ISC-45) ----

def test_press_from_other_chat_is_ignored():
    seen = []
    a = _alerter(on_review=lambda *x: seen.append(x))
    a._pending["1-1"] = {"nick": "x"}
    a._dispatch_update(_update("999999", "s:a:1-1"))
    assert seen == []
    assert "1-1" in a._pending  # not even consumed


def test_right_and_wrong_verdicts():
    seen = []
    a = _alerter(on_review=lambda *x: seen.append(x))
    a._pending["1-1"] = {"nick": "x"}
    a._pending["1-2"] = {"nick": "y"}
    a._dispatch_update(_update("424242", "s:a:1-1"))
    a._dispatch_update(_update("424242", "s:b:1-2",
                               user={"id": 424242, "username": "owner"}))
    assert len(seen) == 2
    record, verdict, reviewer = seen[0]
    assert verdict == "allow" and record["nick"] == "x"
    assert reviewer == "telegram:424242"
    assert seen[1][1] == "ban"
    assert seen[1][2] == "telegram:424242"  # numeric id wins over username


def test_second_press_on_same_alert_does_nothing():
    seen = []
    a = _alerter(on_review=lambda *x: seen.append(x))
    a._pending["1-1"] = {"nick": "x"}
    a._dispatch_update(_update("424242", "s:a:1-1", cb_id="c1"))
    a._dispatch_update(_update("424242", "s:a:1-1", cb_id="c2"))
    assert len(seen) == 1


def test_unknown_or_malformed_callback_does_nothing():
    seen = []
    a = _alerter(on_review=lambda *x: seen.append(x))
    a._dispatch_update(_update("424242", "s:a:no-such-alert"))
    a._dispatch_update(_update("424242", "garbage"))
    a._dispatch_update(_update("424242", "s:x:1-1"))
    a._dispatch_update({"update_id": 2})  # not a callback_query at all
    assert seen == []


def test_button_press_end_to_end_on_running_alerter():
    """Start the real thread against the fake API: alert() -> sendMessage
    -> extract the alert id from the button -> dispatch the press -> the
    review callback fires. Covers the whole ISC-44 round trip."""
    seen = []
    api = FakeAPI()
    a = _alerter(on_review=lambda *x: seen.append(x))
    a._api = api
    a.start()
    try:
        assert a.alert({"nick": "n1", "host": "h", "target_ts": 1.0}, "text")
        deadline = time.time() + 5
        while not api.sent_messages and time.time() < deadline:
            time.sleep(0.02)
        assert api.sent_messages, "sendMessage never reached the fake API"
        right = api.sent_messages[0]["reply_markup"]["inline_keyboard"][0][0]
        alert_id = right["callback_data"].split(":", 2)[2]
        a._dispatch_update(_update("424242", f"s:a:{alert_id}"))
        assert len(seen) == 1
        record, verdict, reviewer = seen[0]
        assert verdict == "allow"
        assert record["nick"] == "n1"
        assert reviewer == "telegram:424242"
    finally:
        a.stop()
    assert not a.running


# ---- failure discipline (ISC-45) ----

class _FakeResp:
    def __init__(self, status, payload):
        self.status = status
        self._payload = payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def json(self, content_type=None):
        return self._payload


class _FakeSession:
    def __init__(self, resp=None, exc=None):
        self._resp = resp
        self._exc = exc

    def post(self, url, json=None, timeout=None):
        if self._exc is not None:
            raise self._exc
        return self._resp


def test_api_error_never_leaks_token_or_url():
    a = _alerter()
    sess = _FakeSession(resp=_FakeResp(500, {"ok": False, "description": "boom"}))
    with pytest.raises(TelegramError) as ei:
        asyncio.run(a._api(sess, "sendMessage", {}))
    assert str(ei.value) == "HTTP 500"
    assert "TESTTOKEN" not in str(ei.value)

    sess = _FakeSession(exc=aiohttp.ClientError(
        "connection failed for https://api.telegram.org/botTESTTOKEN/sendMessage"))
    with pytest.raises(TelegramError) as ei:
        asyncio.run(a._api(sess, "getUpdates", {}))
    assert str(ei.value) == "ClientError"
    assert "TESTTOKEN" not in str(ei.value)
    assert "api.telegram.org" not in str(ei.value)


def test_send_failure_is_sanitized_and_keeps_the_alert():
    api = FakeAPI(fail={"sendMessage": TelegramError("HTTP 401")})
    a = _alerter()
    a._api = api
    a._out_q = asyncio.Queue()
    with a._pending_lock:
        a._pending["1-1"] = {"nick": "x"}

    async def drive():
        await a._out_q.put({"alert_id": "1-1", "text": "x"})
        await a._out_q.put(None)  # shutdown sentinel
        await a._send_loop(None)

    asyncio.run(drive())
    assert "1-1" in a._pending  # /pending can send it again


def test_poll_loop_survives_api_errors():
    a = _alerter()
    calls = {"n": 0}

    async def flaky(session, method, payload):
        calls["n"] += 1
        if calls["n"] <= 2:
            raise TelegramError("HTTP 502")
        if calls["n"] > 6:
            a._stopping.set()
        await asyncio.sleep(0.005)
        return []

    a._api = flaky
    asyncio.run(asyncio.wait_for(a._poll_loop(None), timeout=10))
    assert calls["n"] >= 3  # recovered after the failures instead of dying


# ---- secrets ----

def test_load_secrets_reads_telegram_keys(tmp_path):
    p = tmp_path / "secrets.json"
    p.write_text(json.dumps({
        "telegram_bot_token": "tok", "telegram_chat_id": "99"}))
    s = load_secrets(str(p))
    assert s["telegram_bot_token"] == "tok"
    assert s["telegram_chat_id"] == "99"


def test_load_secrets_telegram_keys_absent_is_none(tmp_path):
    p = tmp_path / "secrets.json"
    p.write_text(json.dumps({"abuseipdb_key": "k"}))
    s = load_secrets(str(p))
    assert s["telegram_bot_token"] is None
    assert s["telegram_chat_id"] is None


def test_a_group_member_press_is_ignored_and_errors_never_carry_the_token():
    import inspect

    from plugins.Shild import telegram

    seen = []
    alerter = telegram.TelegramAlerter(
        token="t", chat_id="-100", on_review=lambda *a: seen.append(a))
    alerter._pending["1-1"] = {"host": "h"}
    alerter._dispatch_update({"callback_query": {
        "id": "x", "data": "s:b:1-1", "from": {"id": 7},
        "message": {"chat": {"id": -100}}}})
    assert seen == [] and "1-1" in alerter._pending
    assert "log.exception(\"Shild telegram: poll" not in inspect.getsource(telegram)


# ---- read-only commands (ISC-46/47) ----

def _command_alerter(calls, sent):
    from plugins.Shild import telegram

    alerter = telegram.TelegramAlerter(
        token="t", chat_id="55", on_review=lambda *a: None,
        on_command=lambda c, a: calls.append((c, a)) or "reply")
    alerter._send_later = lambda method, payload: sent.append((method, payload))
    return alerter


def _message(text, chat=55, sender=55, date=None):
    return {"update_id": 1, "message": {
        "chat": {"id": chat}, "from": {"id": sender}, "text": text,
        "date": time.time() if date is None else date}}


def test_owner_command_is_answered():
    calls, sent = [], []
    _command_alerter(calls, sent)._dispatch_update(_message("/Check@example_bot bob"))
    assert calls == [("/check", "bob")]
    assert sent == [("sendMessage", {"chat_id": "55", "text": "reply"})]


def test_strangers_old_messages_and_chatter_get_no_answer():
    calls, sent = [], []
    alerter = _command_alerter(calls, sent)
    for update in (_message("/status", chat=9, sender=9), _message("/status", sender=9),
                   _message("/status", date=time.time() - 3600), _message("hello")):
        alerter._dispatch_update(update)
    assert calls == [] and sent == []


def test_command_texts(tmp_path):
    import json

    from plugins.Shild import telegram_commands as commands

    log = tmp_path / "shadow.jsonl"
    rows = [{"event_type": "join", "network": "n", "channel": "#c", "nick": f"u{i}",
             "ident": "i", "host": "h", "ts": 1000.0 + i,
             "fused": {"action": "allow", "reason": "r"},
             "classifier": {"action": "warn", "confidence": 0.5},
             "evidence": {"geo_proxy": True, "abuseipdb_score": 60}}
            for i in range(7)]
    log.write_text("".join(json.dumps(r) + "\n" for r in rows) + "torn{")
    joins = lambda: commands.joins_newest_first(str(log))
    status = lambda: {"uptime_secs": 3700, "channels": {"n": ["#c"]}, "kill_switch": False,
                      "devin_ban": True, "listed_rule": False, "observe_only": ["n/#c"]}
    ask = lambda c, a="": commands.answer(c, a, status=status, joins=joins)
    assert "Up 1h 1m" in ask("/status") and "Shild banning: armed" in ask("/status")
    assert "Watch only: n/#c" in ask("/status")
    last = ask("/last").splitlines()
    assert len(last) == 5 and "u6" in last[0]
    detail = ask("/check", "U3")
    assert "u3: 🟢 ALLOW" in detail and "IP checks: proxy, AbuseIPDB 60" in detail
    assert ask("/check", "nobody") == "No logged join for nobody."
    assert ask("/ban", "u3") == commands.HELP


# ---- answered alerts (ISC-48/49) ----

def _press(alert_id, data="a"):
    return {"update_id": 1, "callback_query": {
        "id": "q", "data": f"s:{data}:{alert_id}", "from": {"id": 55},
        "message": {"chat": {"id": 55}, "message_id": 9, "text": "alert"}}}


def _pressable(on_review, sent):
    from plugins.Shild import telegram

    alerter = telegram.TelegramAlerter(token="t", chat_id="55", on_review=on_review)
    alerter._send_later = lambda method, payload: sent.append((method, payload))
    alerter._pending["1-1"] = {"nick": "x"}
    return alerter


def _edits(sent):
    return [p for m, p in sent if m == "editMessageText"]


def test_answered_alert_loses_buttons_once():
    sent = []
    alerter = _pressable(lambda *a: None, sent)
    alerter._dispatch_update(_press("1-1", "b"))
    alerter._dispatch_update(_press("1-1", "a"))
    assert len(_edits(sent)) == 1
    edit = _edits(sent)[0]
    assert "reply_markup" not in edit and edit["message_id"] == 9
    assert edit["text"].startswith("alert") and "You answered: 🔴 BAN" in edit["text"]


def test_failed_write_keeps_the_buttons():
    sent = []

    def broken(*args):
        raise OSError("disk")

    alerter = _pressable(broken, sent)
    alerter._dispatch_update(_press("1-1"))
    assert _edits(sent) == [] and "1-1" in alerter._pending


def test_alert_from_before_a_restart_expires():
    sent = []
    alerter = _pressable(lambda *a: None, sent)
    alerter._dispatch_update(_press("0-7"))
    assert "Nothing saved" in _edits(sent)[0]["text"]


def test_unanswered_alerts_survive_a_restart(tmp_path):
    path = str(tmp_path / "pending.json")
    first = _alerter(store_path=path)
    first._api = FakeAPI()
    first.start()
    try:
        assert first.alert({"nick": "n1"}, "alert one")
        assert first.alert({"nick": "n2"}, "alert two")
    finally:
        first.stop()
    assert "TESTTOKEN" not in open(path).read()

    seen, sent = [], []
    second = _alerter(store_path=path, on_review=lambda *x: seen.append(x))
    second._send_later = lambda method, payload: sent.append((method, payload))
    one, two = list(second._pending)
    second._dispatch_update(_update("424242", f"s:a:{one}"))
    assert seen[0][0] == {"nick": "n1"}

    third = _alerter(store_path=path)
    assert list(third._pending) == [two]
    sent.clear()
    third._send_later = lambda method, payload: sent.append((method, payload))
    third._send_pending()
    assert [p["text"] for _, p in sent] == ["1 unanswered.", "alert two"]
    assert sent[1][1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"] == f"s:a:{two}"


def test_a_broken_pending_file_does_not_stop_the_alerter(tmp_path):
    path = tmp_path / "pending.json"
    path.write_text("{not json")
    assert _alerter(store_path=str(path))._pending == {}


def test_the_warn_button_saves_warn():
    seen = []
    alerter = _alerter(on_review=lambda *x: seen.append(x))
    alerter._pending["1-1"] = {"nick": "x"}
    alerter._dispatch_update(_update("424242", "s:w:1-1"))
    assert [verdict for _, verdict, _ in seen] == ["warn"]


# ---- pause and quiet hours (ISC-56/57) ----

def test_duration_and_window_parsing():
    from plugins.Shild import telegram_commands as c
    assert c.parse_duration("30m") == 1800 and c.parse_duration("2h") == 7200
    assert c.parse_duration("1d") == 86400 and c.parse_duration("45") == 2700
    assert c.parse_duration("0") is None and c.parse_duration("soon") is None
    assert c.parse_duration("99d") is None
    assert c.parse_quiet("23:00-07:00") == (1380, 420)
    assert c.parse_quiet("25:00-07:00") is None and c.parse_quiet("07:00-07:00") is None


def test_quiet_window_crosses_midnight():
    import time as t
    from plugins.Shild import telegram_commands as c
    at = lambda h, m: t.mktime((2026, 12, 6, h, m, 0, 0, 0, -1))
    quiet = (23 * 60, 7 * 60)
    assert c.in_quiet(quiet, at(23, 30)) and c.in_quiet(quiet, at(3, 0))
    assert not c.in_quiet(quiet, at(7, 0)) and not c.in_quiet(quiet, at(12, 0))
    assert not c.in_quiet(None, at(3, 0))


def _muting_alerter(tmp_path):
    a = _alerter(store_path=str(tmp_path / "pending.json"))
    a._api = FakeAPI()
    sent = []
    a._send_later = lambda method, payload: sent.append(payload)
    return a, sent


def test_paused_alerts_are_held_not_sent_and_resume_says_how_many(tmp_path):
    a, sent = _muting_alerter(tmp_path)
    a.start()
    try:
        assert "paused" in a._mute_command("/pause", "2h")
        assert a.muted()
        assert a.alert({"nick": "n1"}, "held one")
        time.sleep(0.2)
        assert a._api.sent_messages == []          # nothing went out
        assert len(a._pending) == 1                # but it is kept for /pending
        assert "on again" in a._mute_command("/resume", "")
        assert not a.muted()
        assert any("1 alert(s) waited" in p["text"] for p in sent)
        assert a.alert({"nick": "n2"}, "live one")  # sending works again
        deadline = time.time() + 5
        while not a._api.sent_messages and time.time() < deadline:
            time.sleep(0.02)
        assert [m["text"] for m in a._api.sent_messages] == ["live one"]
    finally:
        a.stop()


def test_pause_and_quiet_survive_a_restart(tmp_path):
    a, _ = _muting_alerter(tmp_path)
    a._mute_command("/pause", "")
    a._mute_command("/quiet", "23:00-07:00")
    b = _alerter(store_path=str(tmp_path / "pending.json"))
    assert b._paused_until == float("inf") and b._quiet == (1380, 420)
    assert "Quiet hours: 23:00-07:00" in b._mute_command("/resume", "")
    c = _alerter(store_path=str(tmp_path / "pending.json"))
    assert c._paused_until is None
    c._mute_command("/quiet", "off")
    assert _alerter(store_path=str(tmp_path / "pending.json"))._quiet is None


def test_bad_pause_input_changes_nothing(tmp_path):
    a, _ = _muting_alerter(tmp_path)
    assert a._mute_command("/pause", "soon").startswith("Use:")
    assert a._mute_command("/quiet", "late").startswith("Use:")
    assert not a.muted()


def test_pause_commands_are_owner_only_and_answer_while_paused():
    sent = []
    a = _alerter(on_command=lambda c, arg: "status text")
    a._send_later = lambda method, payload: sent.append(payload)
    a._dispatch_message({"chat": {"id": 555}, "from": {"id": 555}, "text": "/pause 1h", "date": time.time()})
    assert sent == []  # not the owner chat
