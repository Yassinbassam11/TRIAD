import pytest
from red.planner.session import SessionStore

pytestmark = pytest.mark.unit


def test_get_creates_once_and_returns_the_same_object():
    store = SessionStore()
    a = store.get("EXR-20261215-001")
    a.cookies["session"] = "abc"
    b = store.get("EXR-20261215-001")
    assert b is a and b.cookies["session"] == "abc"


def test_different_runs_do_not_share_state():
    store = SessionStore()
    store.get("EXR-20261215-001").remember_endpoint("/api/a")
    other = store.get("EXR-20261215-002")
    assert other.discovered_endpoints == set()


def test_failed_payload_is_remembered():
    store = SessionStore()
    session = store.get("EXR-20261215-001")
    assert not session.already_failed("h1")
    session.mark_failed("h1")
    assert session.already_failed("h1")


def test_summary_has_no_full_response_bodies():
    store = SessionStore()
    session = store.get("EXR-20261215-001")
    session.cookies["session"] = "abc"
    session.remember_endpoint("/api/a")
    session.mark_failed("h1")
    summary = session.summary()
    assert summary["known_cookies"] == ["session"]
    assert summary["discovered_endpoints"] == ["/api/a"]
    assert summary["failed_attempts"] == 1
    assert "abc" not in str(summary)  # the cookie VALUE never appears, only its name


def test_drop_removes_the_session():
    store = SessionStore()
    store.get("EXR-20261215-001")
    store.drop("EXR-20261215-001")
    assert store.get("EXR-20261215-001").cookies == {}  # get() after drop makes a fresh one
