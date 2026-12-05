import json

import pytest

from shildml import unbans


class Sched:
    def __init__(self):
        self.events = {}
        self.now = 1000.0

    def add(self, f, when, name):
        assert name not in self.events
        self.events[name] = (when, f)

    def remove(self, name):
        del self.events[name]

    def run_until(self, when):
        while True:
            due = sorted((t, n) for n, (t, _) in self.events.items() if t <= when)
            if not due:
                break
            t, name = due[0]
            self.now = t
            self.events.pop(name)[1]()
        self.now = when


@pytest.fixture
def env(tmp_path):
    sched, sent, ready, warnings = Sched(), [], [True], []

    def make():
        def lift(record):
            if ready[0]:
                sent.append(record["mask"])
            return ready[0]
        return unbans.UnbanQueue(tmp_path / "pending.json", "t", lift=lift,
                                 add_event=sched.add, remove_event=sched.remove,
                                 warn=warnings.append, clock=lambda: sched.now)
    return sched, sent, ready, warnings, make, tmp_path / "pending.json"


def test_unban_survives_restart(env):
    sched, sent, _, _, make, path = env
    first = make()
    first.add("libera", "#a", "*!*@h", "native", 2000.0)
    first.stop()
    assert not sched.events
    second = make()
    assert second.restore() == 1
    sched.run_until(1999.0)
    assert sent == []
    sched.run_until(2000.0)
    assert sent == ["*!*@h"]
    assert json.loads(path.read_text()) == []


def test_overdue_unban_waits_for_connection(env):
    sched, sent, _, _, make, _ = env
    make().add("libera", "#a", "*!*@h", "native", 1100.0)
    sched.events.clear()  # process died
    sched.now = 5000.0
    make().restore()
    sched.run_until(5000.0)
    assert sent == []
    sched.run_until(5000.0 + unbans.RETRY_SECS)
    assert sent == ["*!*@h"]


def test_retries_until_possible_then_gives_up(env):
    sched, sent, ready, warnings, make, _ = env
    queue = make()
    ready[0] = False
    queue.add("libera", "#a", "*!*@h", "native", 1100.0)
    sched.run_until(1500.0)
    assert sent == [] and len(queue) == 1
    ready[0] = True
    sched.run_until(1600.0)
    assert sent == ["*!*@h"] and len(queue) == 0
    ready[0] = False
    queue.add("libera", "#a", "*!*@x", "native", sched.now)
    sched.run_until(sched.now + unbans.GIVE_UP_SECS + unbans.RETRY_SECS)
    assert len(queue) == 0 and not sched.events
    assert "giving up" in warnings[-1]


def test_newer_ban_replaces_older_timer(env):
    sched, sent, _, _, make, _ = env
    queue = make()
    queue.add("libera", "#A", "*!*@h", "native", 1100.0)
    queue.add("libera", "#a", "*!*@h", "native", 3000.0)
    sched.run_until(2000.0)
    assert sent == []
    sched.run_until(3000.0)
    assert sent == ["*!*@h"]


@pytest.mark.parametrize("content", ["not json", "{}", '[{"mask": "x"}]', "[5]"])
def test_bad_file_is_ignored(env, content):
    sched, _, _, _, make, path = env
    path.write_text(content)
    assert make().restore() == 0
    assert not sched.events


def test_lift_now(env):
    sched, sent, ready, _, make, _ = env
    queue = make()
    assert queue.lift_now("libera", "#a", "*!*@h") is None
    queue.add("libera", "#a", "*!*@h", "native", 5000.0)
    ready[0] = False
    assert queue.lift_now("libera", "#a", "*!*@h") is False
    assert len(queue) == 1 and len(sched.events) == 1
    ready[0] = True
    assert queue.lift_now("libera", "#a", "*!*@h") is True
    assert sent == ["*!*@h"] and not sched.events
