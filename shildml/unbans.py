"""Timed unbans that survive a restart.

Used by Shild and SpamGuard. Every temporary ban is written to a small JSON
file until its unban has really been sent, so a restart or reload no longer
turns it into a permanent ban. An unban that cannot be sent when it is due
(not connected yet, not in the channel, not opped, X not logged in) is
retried instead of being dropped.

Free of supybot imports: the plugin passes in the scheduler functions and a
`lift(record) -> bool` callback (True once the unban has been sent).
"""
from __future__ import annotations

import itertools
import json
import os
import threading
import time
from pathlib import Path

RETRY_SECS = 60.0
# How long after the due time an unsendable unban is still retried.
GIVE_UP_SECS = 7 * 86400.0
_FIELDS = ("network", "channel", "mask", "via", "unban_at")
_counter = itertools.count()


class UnbanQueue:
    def __init__(self, path, prefix, *, lift, add_event, remove_event,
                 warn, clock=time.time):
        self._path = Path(path)
        self._prefix = prefix
        self._lift = lift
        self._add_event = add_event
        self._remove_event = remove_event
        self._warn = warn
        self._clock = clock
        self._lock = threading.RLock()
        self._records: dict[str, dict] = {}
        self._events: dict[str, str] = {}  # key -> scheduled event name

    def __len__(self) -> int:
        return len(self._records)

    @staticmethod
    def _key(network, channel, mask) -> str:
        return f"{network}|{channel}|{mask}".lower()

    def add(self, network, channel, mask, via, unban_at) -> None:
        """Remember and schedule one unban. A newer ban on the same mask
        replaces the older one, so the old timer cannot lift it early."""
        record = {"network": network, "channel": channel, "mask": mask,
                  "via": via, "unban_at": float(unban_at)}
        key = self._key(network, channel, mask)
        with self._lock:
            self._records[key] = record
            self._save()
            self._schedule(key, record["unban_at"])

    def lift_now(self, network, channel, mask):
        """Lift a pending unban early. True = sent, False = not possible
        right now (kept and retried), None = nothing was pending."""
        key = self._key(network, channel, mask)
        with self._lock:
            record = self._records.get(key)
            if record is None:
                return None
            self._cancel(key)
            record["unban_at"] = self._clock()
            self._save()
            self._schedule(key, record["unban_at"])
            name = self._events[key]
            self._remove_event(name)
            self._fire(key, name)
            return key not in self._records

    def restore(self) -> int:
        """Reschedule what an earlier run left behind. Overdue unbans wait
        RETRY_SECS first, so the bot has time to connect and join."""
        with self._lock:
            try:
                saved = json.loads(self._path.read_text(encoding="utf-8"))
            except FileNotFoundError:
                return 0
            except (OSError, ValueError) as e:
                self._warn(f"cannot read pending unbans from {self._path}: {e}")
                return 0
            for record in saved if isinstance(saved, list) else []:
                try:
                    record = {name: record[name] for name in _FIELDS}
                    record["unban_at"] = float(record["unban_at"])
                    key = self._key(record["network"], record["channel"], record["mask"])
                except (KeyError, TypeError, ValueError):
                    self._warn(f"skipping bad pending unban entry: {record!r}")
                    continue
                self._records[key] = record
                self._schedule(key, max(record["unban_at"], self._clock() + RETRY_SECS))
            return len(self._records)

    def stop(self) -> None:
        """Cancel the timers but keep the file, for the next load."""
        with self._lock:
            for key in list(self._events):
                self._cancel(key)

    def _cancel(self, key) -> None:
        name = self._events.pop(key, None)
        if name is not None:
            try:
                self._remove_event(name)
            except KeyError:
                pass

    def _schedule(self, key, when) -> None:
        self._cancel(key)
        name = f"{self._prefix}-{id(self)}-{next(_counter)}-{key}"
        self._events[key] = name
        self._add_event(lambda: self._fire(key, name), when, name=name)

    def _fire(self, key, name) -> None:
        with self._lock:
            if self._events.get(key) != name:
                return
            del self._events[key]
            record = self._records[key]
            try:
                done = self._lift(record)
            except Exception as e:
                self._warn(f"unban of {record['mask']} in {record['channel']} failed: {e}")
                done = False
            if not done:
                if self._clock() - record["unban_at"] < GIVE_UP_SECS:
                    self._schedule(key, self._clock() + RETRY_SECS)
                    return
                self._warn(f"giving up on unban of {record['mask']} in "
                           f"{record['network']}/{record['channel']}")
            del self._records[key]
            self._save()

    def _save(self) -> None:
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._path.with_name(self._path.name + ".tmp")
            tmp.write_text(json.dumps(list(self._records.values())), encoding="utf-8")
            os.replace(tmp, self._path)
        except OSError as e:
            # The timer still runs in memory; only the restart safety is lost.
            self._warn(f"cannot save pending unbans to {self._path}: {e}")
