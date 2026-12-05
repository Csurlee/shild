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
import threading
import time
from typing import Callable, Optional

import aiohttp

from supybot import log, world

API_BASE = "https://api.telegram.org"

# callback_data is "s:<a|b>:<alert_id>" -- "a" = Right (allow),
# "b" = Wrong (ban). Kept far under Telegram's 64-byte limit.
_VERDICTS = {"a": "allow", "b": "ban"}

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
                 on_command: Optional[OnCommand] = None):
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
        self._pending_lock = threading.Lock()
        self._sent_ts: list[float] = []
        self._rate_lock = threading.Lock()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._out_q: Optional[asyncio.Queue] = None
        self._session: Optional[aiohttp.ClientSession] = None
        self._thread: Optional[threading.Thread] = None
        self._ready = threading.Event()
        self._stopping = threading.Event()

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
            if len(self._sent_ts) >= self.max_per_hour:
                return False
            self._sent_ts.append(now)
        if self._loop is None or self._out_q is None:
            return False
        alert_id = f"{int(now)}-{next(self._ids)}"
        with self._pending_lock:
            self._pending[alert_id] = review
        try:
            self._loop.call_soon_threadsafe(
                self._out_q.put_nowait,
                {"alert_id": alert_id, "text": text})
        except RuntimeError:
            with self._pending_lock:
                self._pending.pop(alert_id, None)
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
                with self._pending_lock:
                    self._pending.pop(item["alert_id"], None)

    async def _send(self, session, item: dict) -> None:
        await self._api(session, "sendMessage", {
            "chat_id": self.chat_id,
            "text": item["text"],
            "reply_markup": {"inline_keyboard": [[
                {"text": "Right", "callback_data": f"s:a:{item['alert_id']}"},
                {"text": "Wrong", "callback_data": f"s:b:{item['alert_id']}"},
            ]]},
        })

    async def _poll_loop(self, session) -> None:
        offset = None
        backoff = 1.0
        while not self._stopping.is_set():
            try:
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
            self._close(message, "⚪ Expired (the bot restarted). Nothing saved.")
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
        self._answer(cb.get("id"), f"Saved: {verdict}.")
        pressed = ("Right → saved as 🟢 ALLOW" if verdict == "allow"
                   else "Wrong → saved as 🔴 BAN")
        self._close(message, f"✔️ You answered: {pressed}")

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
