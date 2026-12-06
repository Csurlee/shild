"""Telegram alerts for doubtful joins (ISA F17 / ISC-44, ISC-45).

A dedicated SupyThread runs its own asyncio loop for the plugin's whole
lifetime: outbound alerts go through a queue, inbound Right/Wrong button
presses arrive via getUpdates long-polling. ALL Telegram network I/O
lives on that thread -- callers on Limnoria's main thread or the Shild
worker thread only ever call alert(), which is a thread-safe enqueue.

Secrets discipline matches reputation.load_secrets: the bot token and
chat id come from the gitignored secrets file, never the Limnoria
registry, so an @config dump can never leak them.

Failure discipline: every API failure is logged as a bare exception
type name or an HTTP status -- never str(exc) and never the request
URL, both of which embed the bot token (it sits in the API path). A
Telegram outage can therefore never take the bot down: the poll loop
backs off and retries, a failed send drops just that one alert, and
nothing here ever touches irc.state. A button press only records a
human-review verdict -- it never bans, silences or ignores anyone.
"""
from __future__ import annotations

import asyncio
import itertools
import json
import math
import os
import threading
import time
from typing import Callable, Optional

import aiohttp

from supybot import log, world

from . import telegram_commands

API_BASE = "https://api.telegram.org"

# Unanswered alerts are kept this long, and at most this many.
PENDING_MAX_AGE = 7 * 24 * 3600
PENDING_MAX = 200
PENDING_RESEND = 5

# callback_data is "s:<a|w|b>:<alert_id>": the verdict to save. Kept far under Telegram's 64-byte limit.
_VERDICTS = {"a": "allow", "w": "warn", "b": "ban"}

# on_review(review_record, verdict, reviewer) -- invoked on the Telegram
# thread when the configured chat presses a button.
OnReview = Callable[[dict, str, str], None]

# on_command(command, argument) -> reply text. Read-only (ISC-46/47);
# runs on the Telegram thread, so it must never touch irc.state.
OnCommand = Callable[[str, str], str]


class TelegramError(Exception):
    """Sanitized API failure. The message is an exception type name or
    an HTTP status ONLY -- never the request URL (which embeds the bot
    token) and never the response body (which can echo request data)."""


class TelegramAlerter:
    """One instance per Shild plugin, started only when
    plugins.Shild.telegram.enabled was on at plugin load AND the secrets
    file supplied both telegram_bot_token and telegram_chat_id (see
    plugin.py). Not thread-safe by itself except for alert()/stop(),
    which are the only methods other threads call.
    """

    def __init__(self, *, token: str, chat_id, on_review: OnReview,
                 max_per_hour: int = 20, api_base: str = API_BASE,
                 http_timeout: float = 10.0, poll_timeout: int = 25,
                 on_command: Optional[OnCommand] = None,
                 store_path: Optional[str] = None):
        self.token = token
        self.chat_id = str(chat_id)
        self.on_review = on_review
        self.on_command = on_command
        # Messages written before this instance existed are not answered.
        self._born = time.time()
        self.max_per_hour = max_per_hour
        self.api_base = api_base.rstrip("/")
        self.http_timeout = http_timeout
        self.poll_timeout = poll_timeout
        self._ids = itertools.count(1)
        self._answered: set = set()  # alert ids already saved
        self._pending: dict[str, dict] = {}
        # alert id -> (sent at, message text), for /pending and the file
        self._texts: dict[str, tuple] = {}
        self._pending_lock = threading.Lock()
        self.store_path = store_path
        self.state_path = f"{store_path}.state" if store_path else None
        self._paused_until = None  # None, a time, or math.inf (until /resume)
        self._quiet = None         # (start, end) minutes after midnight
        self._held: set = set()    # alert ids kept back while muted
        self._load()
        self._load_state()
        self._sent_ts: list[float] = []
        self._rate_lock = threading.Lock()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._out_q: Optional[asyncio.Queue] = None
        self._session: Optional[aiohttp.ClientSession] = None
        self._thread: Optional[threading.Thread] = None
        self._ready = threading.Event()
        self._stopping = threading.Event()

    # ---- unanswered alerts on disk (ISC-53) ----

    def _load(self) -> None:
        if not self.store_path:
            return
        try:
            with open(self.store_path, encoding="utf-8") as handle:
                saved = json.load(handle)
            now = time.time()
            for alert_id, item in saved.items():
                if now - float(item["ts"]) < PENDING_MAX_AGE:
                    self._pending[alert_id] = item["review"]
                    self._texts[alert_id] = (float(item["ts"]), str(item["text"]))
        except FileNotFoundError:
            pass
        except Exception as e:  # noqa: BLE001 -- a bad file must not stop the bot
            log.warning("Shild telegram: pending alerts not loaded: %s",
                        type(e).__name__)

    # ---- pause and quiet hours (ISC-56/57) ----

    def _load_state(self) -> None:
        if not self.state_path:
            return
        try:
            with open(self.state_path, encoding="utf-8") as handle:
                saved = json.load(handle)
            until = saved.get("paused_until")
            self._paused_until = math.inf if until == "forever" else until
            quiet = saved.get("quiet")
            self._quiet = tuple(quiet) if quiet else None
            self._held = set(saved.get("held") or [])
        except FileNotFoundError:
            pass
        except Exception as e:  # noqa: BLE001
            log.warning("Shild telegram: pause state not loaded: %s", type(e).__name__)

    def _save_state(self) -> None:
        """Call with _pending_lock held."""
        if not self.state_path:
            return
        until = self._paused_until
        try:
            tmp = f"{self.state_path}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump({"paused_until": "forever" if until == math.inf else until,
                           "quiet": list(self._quiet) if self._quiet else None,
                           "held": sorted(self._held)}, handle)
            os.replace(tmp, self.state_path)
        except Exception as e:  # noqa: BLE001
            log.warning("Shild telegram: pause state not saved: %s", type(e).__name__)

    def muted(self, now: Optional[float] = None) -> bool:
        now = time.time() if now is None else now
        if self._paused_until is not None and now < self._paused_until:
            return True
        return telegram_commands.in_quiet(self._quiet, now)

    def _flush_held(self) -> None:
        """When muting ends, one short note instead of a flood."""
        if self.muted():
            return
        with self._pending_lock:
            if self._paused_until is not None and time.time() >= self._paused_until:
                self._paused_until = None
            waiting = [i for i in self._held if i in self._pending]
            if not self._held:
                return
            self._held = set()
            self._save_state()
        if waiting:
            self._send_later("sendMessage", {
                "chat_id": self.chat_id,
                "text": f"{len(waiting)} alert(s) waited while messages were off. "
                        "Send /pending to see them."})

    def _mute_command(self, command: str, argument: str) -> str:
        argument = argument.strip()
        now = time.time()
        if command == "/resume":
            with self._pending_lock:
                self._paused_until = None
                self._save_state()
            self._flush_held()
            return "Alerts are on again." + self._quiet_note()
        if command == "/pause":
            if argument:
                seconds = telegram_commands.parse_duration(argument)
                if seconds is None:
                    return "Use: /pause 30m, /pause 2h, /pause 1d (up to 30 days), or /pause for no time limit."
                until = now + seconds
                text = "Alerts paused until " + time.strftime("%d.%m %H:%M", time.localtime(until)) + " (server time)."
            else:
                until = math.inf
                text = "Alerts paused until you send /resume."
            with self._pending_lock:
                self._paused_until = until
                self._save_state()
            return text + " Alerts are kept: /pending shows them."
        # /quiet
        if argument.lower() in ("off", "none", "clear"):
            with self._pending_lock:
                self._quiet = None
                self._save_state()
            self._flush_held()
            return "Quiet hours are off."
        if not argument:
            return self._quiet_note().strip() or "No quiet hours. Use /quiet 23:00-07:00."
        window = telegram_commands.parse_quiet(argument)
        if window is None:
            return "Use: /quiet 23:00-07:00 (server time), or /quiet off."
        with self._pending_lock:
            self._quiet = window
            self._save_state()
        return (f"No alerts between {telegram_commands.clock(window[0])} and "
                f"{telegram_commands.clock(window[1])} every day (server time). "
                "Alerts are kept: /pending shows them.")

    def _quiet_note(self) -> str:
        if not self._quiet:
            return ""
        return (f" Quiet hours: {telegram_commands.clock(self._quiet[0])}-"
                f"{telegram_commands.clock(self._quiet[1])}.")

    def _save(self) -> None:
        """Call with _pending_lock held."""
        for alert_id in list(self._texts):
            if alert_id not in self._pending:
                del self._texts[alert_id]
        for alert_id in list(self._texts)[:-PENDING_MAX]:
            del self._texts[alert_id]
            self._pending.pop(alert_id, None)
        if not self.store_path:
            return
        try:
            tmp = f"{self.store_path}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump({i: {"ts": ts, "text": text, "review": self._pending[i]}
                           for i, (ts, text) in self._texts.items()}, handle)
            os.replace(tmp, self.store_path)
        except Exception as e:  # noqa: BLE001
            log.warning("Shild telegram: pending alerts not saved: %s",
                        type(e).__name__)

    def _drop(self, alert_id: str) -> None:
        with self._pending_lock:
            self._pending.pop(alert_id, None)
            self._save()

    def _send_pending(self) -> None:
        with self._pending_lock:
            waiting = [(i, text) for i, (_ts, text) in self._texts.items()
                       if i in self._pending]
        shown = waiting[-PENDING_RESEND:]
        note = (f"{len(waiting)} unanswered." if waiting else "Nothing is waiting.")
        if len(waiting) > len(shown):
            note += f" Sending the newest {len(shown)}."
        self._send_later("sendMessage", {"chat_id": self.chat_id, "text": note})
        for alert_id, text in shown:
            self._send_later("sendMessage", self._alert_payload(alert_id, text))

    def _alert_payload(self, alert_id: str, text: str) -> dict:
        return {
            "chat_id": self.chat_id,
            "text": text,
            "reply_markup": {"inline_keyboard": [[
                {"text": "🟢 Allow", "callback_data": f"s:a:{alert_id}"},
                {"text": "🟡 Warn", "callback_data": f"s:w:{alert_id}"},
                {"text": "🔴 Ban", "callback_data": f"s:b:{alert_id}"},
            ]]},
        }

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    # ---- caller-thread API (safe from any thread) ----

    def start(self) -> None:
        if self._thread is not None:
            return
        self._stopping.clear()
        self._ready.clear()
        self._thread = world.SupyThread(target=self._run, name="ShildTelegram")
        self._thread.daemon = True
        self._thread.start()
        self._ready.wait(timeout=5.0)

    def stop(self, timeout: float = 8.0) -> None:
        self._stopping.set()
        if self._loop is not None and self._out_q is not None:
            try:
                self._loop.call_soon_threadsafe(self._out_q.put_nowait, None)
            except RuntimeError:
                pass  # loop already closed
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None
            self._loop = None
            self._out_q = None
            self._session = None

    def alert(self, review: dict, text: str) -> bool:
        """Queue one alert message with Right/Wrong buttons. `review` is
        the record handed back to on_review if a button is pressed.
        Returns False when rate-limited or the worker isn't running --
        callers treat that as "no alert", never an error."""
        now = time.time()
        with self._rate_lock:
            self._sent_ts = [t for t in self._sent_ts if now - t < 3600.0]
            if len(self._sent_ts) >= self.max_per_hour and not self.muted(now):
                return False
            if not self.muted(now):
                self._sent_ts.append(now)
        if self._loop is None or self._out_q is None:
            return False
        alert_id = f"{int(now)}-{next(self._ids)}"
        muted = self.muted(now)
        with self._pending_lock:
            self._pending[alert_id] = review
            self._texts[alert_id] = (now, text)
            if muted:
                self._held.add(alert_id)
                self._save_state()
            self._save()
        if muted:
            return True  # kept for /pending; nothing is sent until muting ends
        try:
            self._loop.call_soon_threadsafe(
                self._out_q.put_nowait,
                {"alert_id": alert_id, "text": text})
        except RuntimeError:
            self._drop(alert_id)
            return False
        return True

    # ---- Telegram thread (event loop) ----

    def _run(self) -> None:
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        self._out_q = asyncio.Queue()
        self._ready.set()
        try:
            self._loop.run_until_complete(self._main())
        finally:
            self._loop.close()

    async def _main(self) -> None:
        async with aiohttp.ClientSession() as session:
            self._session = session
            sender = asyncio.ensure_future(self._send_loop(session))
            poller = asyncio.ensure_future(self._poll_loop(session))
            try:
                await sender  # returns on stop(); the long poll is then cancelled
            finally:
                for task in (sender, poller):
                    task.cancel()
                await asyncio.gather(sender, poller, return_exceptions=True)
                self._session = None

    async def _send_loop(self, session) -> None:
        while True:
            item = await self._out_q.get()
            if item is None:  # shutdown sentinel from stop()
                return
            try:
                await self._send(session, item)
            except Exception as e:  # noqa: BLE001 -- one bad alert must not kill the loop
                # TelegramError's message is already sanitized; anything
                # else could embed the token-bearing URL, so log only
                # the type name.
                detail = str(e) if isinstance(e, TelegramError) else type(e).__name__
                log.warning("Shild telegram: alert send failed: %s", detail)
                # Kept: /pending sends it again.

    async def _send(self, session, item: dict) -> None:
        await self._api(session, "sendMessage",
                        self._alert_payload(item["alert_id"], item["text"]))

    async def _poll_loop(self, session) -> None:
        offset = None
        backoff = 1.0
        while not self._stopping.is_set():
            try:
                self._flush_held()
                offset = await self._poll_once(session, offset)
                backoff = 1.0
            except asyncio.CancelledError:
                raise
            except TelegramError as e:
                log.warning("Shild telegram: getUpdates failed: %s", e)
                await asyncio.sleep(min(backoff, 30.0))
                backoff = min(backoff * 2.0, 30.0)
            except Exception as e:  # noqa: BLE001 -- the poll loop must never die
                log.warning("Shild telegram: poll loop error: %s", type(e).__name__)
                await asyncio.sleep(5.0)

    async def _poll_once(self, session, offset):
        """One getUpdates round. Returns the next offset (None until the
        first update arrives)."""
        payload = {"timeout": self.poll_timeout,
                   "allowed_updates": ["callback_query", "message"]}
        if offset is not None:
            payload["offset"] = offset
        updates = await self._api(session, "getUpdates", payload)
        new_offset = offset
        for update in updates or []:
            try:
                new_offset = update["update_id"] + 1
            except (KeyError, TypeError):
                continue
            try:
                self._dispatch_update(update)
            except Exception:  # noqa: BLE001 -- one bad update must not kill polling
                log.exception("Shild telegram: bad update")
        return new_offset

    # ---- update handling (runs on the Telegram thread) ----

    def _dispatch_update(self, update: dict) -> None:
        if update.get("message"):
            self._dispatch_message(update["message"])
            return
        cb = update.get("callback_query")
        if not cb:
            return
        chat = ((cb.get("message") or {}).get("chat") or {})
        # ISC-45: only presses from the configured chat count. Everything
        # else -- another chat, another bot's message, a forged payload --
        # is ignored before any verdict is even considered.
        if str(chat.get("id")) != self.chat_id:
            return
        if str((cb.get("from") or {}).get("id")) != self.chat_id:
            return  # a group member is not the owner: private chat only
        parts = (cb.get("data") or "").split(":", 2)
        verdict = _VERDICTS.get(parts[1]) if len(parts) == 3 and parts[0] == "s" else None
        alert_id = parts[2] if verdict else ""
        user = cb.get("from") or {}
        reviewer = "telegram:{}".format(
            user.get("id") or user.get("username") or "unknown")
        if verdict is None:
            self._answer(cb.get("id"), "Unknown button.")
            return
        with self._pending_lock:
            done = alert_id in self._answered
            review = None if done else self._pending.pop(alert_id, None)
        if done:
            self._answer(cb.get("id"), "Already saved.")
            return
        message = cb.get("message") or {}
        if review is None:
            self._answer(cb.get("id"), "Expired: nothing saved.")
            self._close(message, "⚪ Already answered or too old. Nothing saved.")
            return
        try:
            self.on_review(review, verdict, reviewer)
        except Exception:  # noqa: BLE001 -- a failed write must not break polling
            log.exception("Shild telegram: review callback failed")
            with self._pending_lock:
                self._pending[alert_id] = review  # buttons stay, try again
            self._answer(cb.get("id"), "Not saved. Try again.")
            return
        with self._pending_lock:
            self._answered.add(alert_id)
            self._save()
        self._answer(cb.get("id"), f"Saved: {verdict}.")
        self._close(message, f"✔️ You answered: {telegram_commands.mark(verdict)}"
                             " (saved as your mark, nothing was done to them)")

    def _close(self, message: dict, note: str) -> None:
        """Rewrites an alert with `note` under it. Editing the text without
        a reply_markup removes the two buttons."""
        if message.get("message_id") is None or not message.get("text"):
            return
        self._send_later("editMessageText", {
            "chat_id": self.chat_id, "message_id": message["message_id"],
            "text": f"{message['text']}\n\n{note}"[:4000]})

    def _dispatch_message(self, message: dict) -> None:
        """A `/command` from the owner's private chat gets a text reply;
        everything else is ignored without an answer (ISC-47)."""
        if (self.on_command is None
                or str((message.get("chat") or {}).get("id")) != self.chat_id
                or str((message.get("from") or {}).get("id")) != self.chat_id
                or (message.get("date") or 0) < self._born - 5):
            return
        words = str(message.get("text") or "").split(None, 1)
        if not words or not words[0].startswith("/"):
            return
        command = words[0].split("@", 1)[0].lower()
        if command == "/pending":
            self._send_pending()
            return
        if command in ("/pause", "/resume", "/quiet"):
            self._send_later("sendMessage", {
                "chat_id": self.chat_id,
                "text": self._mute_command(command, words[1] if len(words) > 1 else "")})
            return
        try:
            reply = self.on_command(command, words[1] if len(words) > 1 else "")
        except Exception:  # noqa: BLE001 -- a failed lookup must not break polling
            log.exception("Shild telegram: command failed")
            reply = "That did not work; see the bot's log."
        self._send_later("sendMessage", {"chat_id": self.chat_id,
                                         "text": reply[:4000]})

    def _answer(self, callback_query_id, text: str) -> None:
        if callback_query_id is not None:
            self._send_later("answerCallbackQuery", {
                "callback_query_id": callback_query_id, "text": text})

    def _send_later(self, method: str, payload: dict) -> None:
        session = self._session
        if session is None:
            return

        async def _do() -> None:
            try:
                await self._api(session, method, payload)
            except TelegramError as e:
                log.warning("Shild telegram: %s failed: %s", method, e)
            except Exception as e:  # noqa: BLE001
                log.warning("Shild telegram: %s failed: %s", method,
                            type(e).__name__)

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return  # no loop (e.g. a unit test calling dispatch directly)
        asyncio.ensure_future(_do())

    # ---- HTTP (only ever called on the Telegram thread) ----

    async def _api(self, session, method: str, payload: dict):
        url = f"{self.api_base}/bot{self.token}/{method}"
        total = (self.poll_timeout + self.http_timeout + 5.0
                 if method == "getUpdates" else self.http_timeout)
        status = None
        data = None
        try:
            async with session.post(
                    url, json=payload,
                    timeout=aiohttp.ClientTimeout(total=total)) as resp:
                status = resp.status
                try:
                    data = await resp.json(content_type=None)
                except ValueError:
                    data = None
        except (aiohttp.ClientError, asyncio.TimeoutError) as e:
            raise TelegramError(type(e).__name__) from None
        if status != 200 or not isinstance(data, dict) or not data.get("ok"):
            raise TelegramError(f"HTTP {status}")
        return data.get("result")
