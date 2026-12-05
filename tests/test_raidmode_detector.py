"""Pure tests for plugins/RaidMode/detector.py."""
from plugins.RaidMode.detector import RaidDetector

K = ("libera", "#chan")


def _burst(det, key, start, n, gap=1.0):
    out = []
    for i in range(n):
        t = det.record_join(key, start + i * gap)
        if t:
            out.append(t)
    return out


def test_no_raid_below_threshold():
    det = RaidDetector(threshold=5, window_secs=10, calm_secs=60)
    assert _burst(det, K, 0, 4) == []
    assert not det.is_active(K)


def test_raid_starts_exactly_at_threshold_once():
    det = RaidDetector(threshold=5, window_secs=10, calm_secs=60)
    out = _burst(det, K, 0, 9)
    assert len(out) == 1 and out[0].kind == "start" and out[0].joins == 5
    assert det.is_active(K)


def test_slow_joins_never_trigger():
    det = RaidDetector(threshold=5, window_secs=10, calm_secs=60)
    assert _burst(det, K, 0, 30, gap=5.0) == []


def test_raid_ends_only_after_calm_period():
    det = RaidDetector(threshold=3, window_secs=10, calm_secs=60)
    _burst(det, K, 0, 3)
    assert det.tick(30) == []                      # still inside calm period
    ended = det.tick(2 + 60)
    assert len(ended) == 1 and ended[0].kind == "end"
    assert ended[0].duration >= 60 and not det.is_active(K)


def test_continued_spike_postpones_the_end():
    det = RaidDetector(threshold=3, window_secs=10, calm_secs=60)
    _burst(det, K, 0, 3)
    _burst(det, K, 50, 3)                          # hot again at ~52
    assert det.tick(100) == []
    assert len(det.tick(52 + 60)) == 1


def test_channels_are_independent():
    det = RaidDetector(threshold=3, window_secs=10, calm_secs=60)
    other = ("undernet", "#chan")
    _burst(det, K, 0, 3)
    assert det.is_active(K) and not det.is_active(other)
    assert _burst(det, other, 0, 2) == []


def test_new_raid_can_start_after_one_ended():
    det = RaidDetector(threshold=3, window_secs=10, calm_secs=60)
    _burst(det, K, 0, 3)
    det.tick(200)
    again = _burst(det, K, 300, 3)
    assert len(again) == 1 and again[0].kind == "start"


def test_idle_keys_are_forgotten():
    det = RaidDetector(threshold=3, window_secs=10, calm_secs=60)
    det.record_join(K, 0)
    det.tick(1000)
    assert det.active() == {} and K not in det._state


def test_active_reports_start_time():
    det = RaidDetector(threshold=2, window_secs=10, calm_secs=60)
    _burst(det, K, 5, 2)
    assert det.active() == {K: 6.0}
