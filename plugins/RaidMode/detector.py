"""Join-spike detection for RaidMode. Pure: no supybot import, and every
method takes `now` so tests need no clock.

A channel is "in a raid" once `threshold` joins land within `window_secs`.
It stays in a raid until `calm_secs` pass without that rate being reached
again, so one burst does not flip the state on and off.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Hashable, Optional


@dataclass(frozen=True)
class Transition:
    kind: str            # "start" or "end"
    key: Hashable
    joins: int           # joins inside the window at that moment
    duration: float = 0.0  # seconds since the raid started (end only)


class _State:
    __slots__ = ("joins", "active_since", "last_hot")

    def __init__(self) -> None:
        self.joins: deque = deque()
        self.active_since: Optional[float] = None
        self.last_hot: float = 0.0


class RaidDetector:
    def __init__(self, threshold: int = 8, window_secs: float = 20.0,
                 calm_secs: float = 120.0) -> None:
        self.threshold = max(2, int(threshold))
        self.window = float(window_secs)
        self.calm = float(calm_secs)
        self._state: dict = {}

    def _prune(self, state: _State, now: float) -> None:
        cutoff = now - self.window
        while state.joins and state.joins[0] <= cutoff:
            state.joins.popleft()

    def record_join(self, key: Hashable, now: float) -> Optional[Transition]:
        state = self._state.setdefault(key, _State())
        self._prune(state, now)
        state.joins.append(now)
        if len(state.joins) >= self.threshold:
            state.last_hot = now
            if state.active_since is None:
                state.active_since = now
                return Transition("start", key, len(state.joins))
        return None

    def tick(self, now: float) -> list:
        """Ends raids that have been calm long enough and forgets idle keys."""
        out = []
        for key in list(self._state):
            state = self._state[key]
            self._prune(state, now)
            if state.active_since is not None and now - state.last_hot >= self.calm:
                out.append(Transition("end", key, len(state.joins),
                                      now - state.active_since))
                state.active_since = None
            if state.active_since is None and not state.joins:
                del self._state[key]
        return out

    def active(self) -> dict:
        """key -> epoch seconds the raid started, for every channel in a raid."""
        return {k: s.active_since for k, s in self._state.items()
                if s.active_since is not None}

    def is_active(self, key: Hashable) -> bool:
        state = self._state.get(key)
        return state is not None and state.active_since is not None
