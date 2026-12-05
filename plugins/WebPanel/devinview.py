"""Data for /panel/devin: is Devin usable right now, and what has it answered.
No supybot import.

The status check runs only `devin auth status` (no model call) and opens one
TCP connection to the API. `auth status` exits 0 even when logged out and
prints account details, so only the start of its output is looked at and none
of it is returned.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import threading
import time
from pathlib import Path

from shildml.devin import load_reviews, review_key, reviews_path

from .logs import tail_lines

API_HOST = "api.devin.ai"
_CACHE_SECS = 60.0
_READ_BYTES = 512 * 1024


def _reach() -> bool:
    try:
        with socket.create_connection((API_HOST, 443), timeout=5):
            return True
    except OSError:
        return False


def check(binary: str, run=subprocess.run, reach=_reach) -> "tuple[bool, str]":
    """(online, reason-when-offline). Never raises."""
    if not Path(binary).is_file():
        return False, "the devin program is not installed"
    env = {k: os.environ[k] for k in ("HOME", "LANG", "LC_ALL") if k in os.environ}
    env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
    try:
        proc = run([binary, "auth", "status"], cwd="/", env=env,
                   stdin=subprocess.DEVNULL, capture_output=True, text=True,
                   errors="replace", timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False, "the login check did not answer"
    if proc.returncode != 0:
        return False, "the login check failed"
    if not proc.stdout.lstrip().startswith("Logged in"):
        return False, "not logged in"
    if not reach():
        return False, f"{API_HOST} cannot be reached"
    return True, ""


class Cache:
    """One status check per minute, however often the page is loaded."""

    def __init__(self, fetch):
        self._fetch = fetch
        self._lock = threading.Lock()
        self._at = None
        self._value = None

    def get(self, now: "float | None" = None):
        now = time.time() if now is None else now
        with self._lock:
            if self._at is None or now - self._at >= _CACHE_SECS:
                self._value, self._at = self._fetch(), now
            return self._value


def add_review(path, key: str, verdict: str, reviewer: str,
               now: "float | None" = None) -> None:
    """Appends one mark. Raises OSError if it cannot be saved."""
    record = {"key": key, "verdict": verdict, "reviewer": reviewer,
              "ts": time.time() if now is None else now}
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")


def find(log_path, key: str, limit: int) -> "dict | None":
    """The successful answer named `key`, among the newest `limit`."""
    for record in recent(log_path, limit):
        if record.get("ok") and review_key(record) == key:
            return record
    return None


def recent(path, limit: int) -> list:
    """The newest `limit` records of devin_advice.jsonl, newest first. A
    missing file or a torn line contributes nothing."""
    try:
        lines = tail_lines(Path(path), limit * 2, _READ_BYTES)
    except OSError:
        return []
    out = []
    for line in reversed(lines):
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict):
            out.append(record)
            if len(out) >= limit:
                break
    return out
