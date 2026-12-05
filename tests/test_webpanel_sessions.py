"""Unit tests for plugins/WebPanel/sessions.py -- login sessions and the
session cookie."""
from plugins.WebPanel import sessions
from plugins.WebPanel.sessions import SessionStore, fingerprint, token_from_cookie

CREDS = fingerprint("alice", "hash-one")


def _store(**kwargs):
    return SessionStore(idle_secs=1800, max_secs=43200, **kwargs)


def test_tokens_are_random_and_not_stored():
    store = _store()
    first = store.create("alice", CREDS, now=0)
    second = store.create("alice", CREDS, now=0)
    assert first != second and len(first) >= 43
    assert first not in store._sessions and second not in store._sessions


def test_lookup_returns_the_user_only_for_a_known_token():
    store = _store()
    token = store.create("alice", CREDS, now=0)
    assert store.lookup(token, CREDS, now=1) == "alice"
    assert store.lookup("made-up", CREDS, now=1) is None
    assert store.lookup(None, CREDS, now=1) is None


def test_idle_expiry_slides_with_use():
    store = _store()
    token = store.create("alice", CREDS, now=0)
    assert store.lookup(token, CREDS, now=1799) == "alice"
    assert store.lookup(token, CREDS, now=3598) == "alice"
    assert store.lookup(token, CREDS, now=3598 + 1800) is None
    assert store.lookup(token, CREDS, now=3599) is None  # gone for good


def test_absolute_expiry_applies_to_a_busy_session():
    store = _store()
    token = store.create("alice", CREDS, now=0)
    for now in range(1000, 43200, 1000):
        assert store.lookup(token, CREDS, now=now) == "alice"
    assert store.lookup(token, CREDS, now=43200) is None


def test_changed_credentials_end_the_session():
    store = _store()
    token = store.create("alice", CREDS, now=0)
    assert store.lookup(token, fingerprint("alice", "hash-two"), now=1) is None
    assert store.lookup(token, CREDS, now=1) is None


def test_destroy():
    store = _store()
    token = store.create("alice", CREDS, now=0)
    store.destroy(token)
    store.destroy(None)
    assert store.lookup(token, CREDS, now=1) is None


def test_store_is_bounded_and_drops_the_least_recently_used():
    store = _store(max_sessions=2)
    old = store.create("alice", CREDS, now=0)
    kept = store.create("alice", CREDS, now=1)
    store.lookup(old, CREDS, now=2)
    new = store.create("alice", CREDS, now=3)
    assert len(store._sessions) == 2
    assert store.lookup(kept, CREDS, now=4) is None
    assert store.lookup(old, CREDS, now=4) == "alice"
    assert store.lookup(new, CREDS, now=4) == "alice"


def test_cookie_parsing():
    assert token_from_cookie("a=1; shildpanel=tok; b=2") == "tok"
    for header in (None, "", "a=1", "shildpanel=", "xshildpanel=tok",
                   "shildpanel=" + "x" * 9000):
        assert token_from_cookie(header) is None


def test_cookie_attributes():
    for value in (sessions.set_cookie("tok"), sessions.clear_cookie()):
        assert "HttpOnly" in value and "SameSite=Strict" in value
        assert "Path=/panel" in value and "Secure" not in value
    assert "Max-Age=0" in sessions.clear_cookie()
