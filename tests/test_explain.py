"""Why the classifier doubted a join (ISC-50/51). Pure."""
import numpy as np

from plugins.Shild import telegram_commands as commands
from shildml import features, infer


def _classifier_that_doubts_raw_ips(tmp_path):
    clf = infer.Classifier(tmp_path / "none.npz")
    w = np.zeros((3, features.N_FEATURES), dtype=np.float32)
    w[1, features.FEATURE_NAMES.index("host_is_raw_ip")] = 4.0
    clf._layer_spec = [{"w": w, "b": np.zeros(3, dtype=np.float32), "act": "none"}]
    clf._meta = {"actions": features.ACTIONS}
    clf._forward = lambda x: x @ w.T
    return clf


def test_only_the_part_that_matters_is_named(tmp_path):
    parts = _classifier_that_doubts_raw_ips(tmp_path).explain("bob", "bob", "203.0.113.9")
    assert [name for name, _ in parts] == ["host"] and parts[0][1] > 0.3


def test_why_and_checks_texts():
    record = {"nick": "n", "ident": "i", "host": "h", "classifier": {"action": "ban"}}
    assert commands.why(record, lambda *a, **k: [("host", 0.4)]) == "Pushed by (estimate): host +40%"
    assert "no single part" in commands.why(record, lambda *a, **k: [])
    assert commands.why({**record, "classifier": {"action": "allow"}}, None) == ""

    def broken(*a, **k):
        raise ValueError

    assert commands.why(record, broken) == ""
    assert commands.checks(None) == "IP checks: not run"
    assert commands.checks({"geo_proxy": False}) == "IP checks: nothing flagged"
    assert commands.checks({"dronebl_type": 3, "country": "DE"}) == "IP checks: DroneBL listed\nDE"
