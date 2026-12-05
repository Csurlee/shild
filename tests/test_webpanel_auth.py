"""Unit tests for plugins/WebPanel/auth.py -- the highest-value test file
in the WebPanel plan: this is the module a login bypass or a serial-
server denial-of-service would live in if either exists.
"""
import pytest

from plugins.WebPanel.auth import (
    AuthResult,
    LockoutTracker,
    PanelCredentials,
    check_login,
    hash_password,
    verify_password,
)


# ---- hashing ----

def test_hash_and_verify_roundtrip():
    h = hash_password("correct horse battery staple", iterations=100)
    assert verify_password("correct horse battery staple", h)


def test_verify_rejects_wrong_password():
    h = hash_password("right", iterations=100)
    assert not verify_password("wrong", h)


def test_verify_rejects_corrupt_hash():
    assert not verify_password("anything", "not-even-close-to-a-hash")


def test_verify_rejects_wrong_algorithm_tag():
    assert not verify_password("x", "bcrypt$12$abc$def")


def test_verify_rejects_truncated_hash():
    h = hash_password("right", iterations=100)
    truncated = h.rsplit("$", 1)[0]  # drop the derived-key field
    assert not verify_password("right", truncated)


def test_verify_rejects_empty_derived_key_without_raising():
    """Regression, 2026-08-24: a well-formed hash string with an empty
    dk_b64 field (dklen=0) used to make pbkdf2_hmac itself raise
    ValueError, uncaught -- breaking this function's own "never raises"
    contract instead of failing closed like every other corrupt-hash
    case."""
    h = hash_password("right", iterations=100)
    algorithm, iterations_s, salt_b64, _dk_b64 = h.split("$")
    degenerate = f"{algorithm}${iterations_s}${salt_b64}$"
    assert verify_password("right", degenerate) is False


def test_verify_rejects_zero_iterations_without_raising():
    """Same class of regression as the empty-dk_b64 case above, for
    iterations<=0 (also raises ValueError from pbkdf2_hmac itself)."""
    h = hash_password("right", iterations=100)
    algorithm, _iterations_s, salt_b64, dk_b64 = h.split("$")
    degenerate = f"{algorithm}$0${salt_b64}${dk_b64}"
    assert verify_password("right", degenerate) is False


def test_verify_rejects_non_base64_fields():
    assert not verify_password("x", "pbkdf2_sha256$100$not b64!$also not b64!")


def test_verify_never_raises_on_garbage():
    for garbage in ("", "$$$$", "pbkdf2_sha256$notanumber$AA==$AA==", None):
        try:
            if garbage is None:
                continue  # type: ignore[unreachable]
            assert verify_password("x", garbage) is False
        except Exception as e:  # pragma: no cover - the assertion IS the test
            pytest.fail(f"verify_password raised on {garbage!r}: {e}")


# ---- lockout ----

def test_lockout_locks_after_max_failures():
    lt = LockoutTracker(max_failures=3, lockout_secs=60)
    now = 1000.0
    assert not lt.is_locked("1.2.3.4", now)
    lt.record_failure("1.2.3.4", now)
    lt.record_failure("1.2.3.4", now)
    assert not lt.is_locked("1.2.3.4", now)  # 2 failures, not locked yet
    lt.record_failure("1.2.3.4", now)
    assert lt.is_locked("1.2.3.4", now)  # 3rd failure trips the lock


def test_lockout_success_resets_counter():
    lt = LockoutTracker(max_failures=3, lockout_secs=60)
    now = 1000.0
    lt.record_failure("1.2.3.4", now)
    lt.record_failure("1.2.3.4", now)
    lt.record_success("1.2.3.4")
    lt.record_failure("1.2.3.4", now)
    assert not lt.is_locked("1.2.3.4", now)  # counter was reset, only 1 since


def test_lockout_expires():
    lt = LockoutTracker(max_failures=1, lockout_secs=10)
    now = 1000.0
    lt.record_failure("1.2.3.4", now)
    assert lt.is_locked("1.2.3.4", now + 5)
    assert not lt.is_locked("1.2.3.4", now + 11)


def test_lockout_window_slides():
    # Failures more than window_secs apart don't accumulate toward the
    # same lockout.
    lt = LockoutTracker(max_failures=2, lockout_secs=60, window_secs=60)
    lt.record_failure("1.2.3.4", 1000.0)
    lt.record_failure("1.2.3.4", 1000.0 + 61.0)  # window elapsed, resets
    assert not lt.is_locked("1.2.3.4", 1000.0 + 61.0)


def test_lockout_state_stays_bounded():
    lt = LockoutTracker(max_failures=5, lockout_secs=60, max_tracked_ips=256)
    for i in range(10_000):
        lt.record_failure(f"10.0.{i // 256}.{i % 256}", 1000.0 + i * 0.001)
    assert len(lt._state) <= 256


def test_lockout_scoped_per_ip():
    lt = LockoutTracker(max_failures=2, lockout_secs=60)
    lt.record_failure("1.1.1.1", 1000.0)
    lt.record_failure("1.1.1.1", 1000.0)
    assert lt.is_locked("1.1.1.1", 1000.0)
    assert not lt.is_locked("2.2.2.2", 1000.0)


# ---- check_login: the decision for one login attempt ----

CREDS = PanelCredentials(username="csurlee", password_hash=hash_password("realpass", iterations=100))


def _lockout():
    return LockoutTracker(max_failures=5, lockout_secs=60)


def _try(username, password, lockout, creds=CREDS):
    return check_login(creds, username, password, "1.2.3.4", lockout, now=1000.0)


def test_check_login_not_configured():
    assert _try("csurlee", "realpass", _lockout(), creds=None) == AuthResult.NOT_CONFIGURED


def test_check_login_correct_credentials():
    assert _try("csurlee", "realpass", _lockout()) == AuthResult.OK


@pytest.mark.parametrize("username,password", [
    ("csurlee", "wrong"), ("nosuchuser", "realpass"), ("", ""),
    ("csürlee", "realpass"), ("csurlee", "x" * 5000), ("x" * 5000, "realpass"),
])
def test_check_login_rejects_and_counts(username, password):
    lockout = _lockout()
    assert _try(username, password, lockout) == AuthResult.UNAUTHORIZED
    assert lockout._state["1.2.3.4"][0] == 1


def test_check_login_non_ascii_and_long_credentials():
    for user, password in (("jürgen", "pässwörd 密码:€"), ("a", "p" * 3000)):
        creds = PanelCredentials(user, hash_password(password, iterations=100))
        assert _try(user, password, _lockout(), creds=creds) == AuthResult.OK


def test_check_login_locks_out_even_the_right_password():
    lockout = _lockout()
    for _ in range(5):
        assert _try("csurlee", "wrong", lockout) == AuthResult.UNAUTHORIZED
    assert _try("csurlee", "realpass", lockout) == AuthResult.LOCKED


def test_check_login_success_resets_failures():
    lockout = _lockout()
    _try("csurlee", "wrong", lockout)
    _try("csurlee", "realpass", lockout)
    assert "1.2.3.4" not in lockout._state
