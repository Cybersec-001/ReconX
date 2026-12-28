"""Login: repeated wrong passwords lock the account for a while, per username."""
import os

os.environ.setdefault("SECRET_KEY", "test-secret-key")

import pytest

import app as rx

USERNAME = "lockout_test_user"
PASSWORD = "correct-horse-1234"


@pytest.fixture()
def user():
    rx.limiter.reset()
    rx._login_failures.clear()
    with rx.app.app_context():
        existing = rx.User.query.filter_by(username=USERNAME).first()
        if existing:
            rx.db.session.delete(existing)
            rx.db.session.commit()
        u = rx.User(username=USERNAME)
        u.set_password(PASSWORD)
        rx.db.session.add(u)
        rx.db.session.commit()
    yield
    rx._login_failures.clear()
    with rx.app.app_context():
        leftover = rx.User.query.filter_by(username=USERNAME).first()
        if leftover:
            rx.db.session.delete(leftover)
            rx.db.session.commit()


def make_client():
    rx.app.config["TESTING"] = True
    client = rx.app.test_client()
    with client.session_transaction() as sess:
        sess["_csrf"] = "lockout-csrf"
    return client


def attempt(client, password):
    rx.limiter.reset()  # the per-IP limiter would otherwise hide the per-account rule
    return client.post("/login", data={"username": USERNAME, "password": password,
                                       "csrf_token": "lockout-csrf"})


def test_five_wrong_passwords_lock_the_account(user):
    client = make_client()
    for _ in range(rx.LOGIN_MAX_FAILURES):
        assert attempt(client, "wrong-password-1").status_code == 200
    locked = attempt(client, PASSWORD)
    assert locked.status_code == 429
    assert b"Too many wrong passwords" in locked.data


def test_a_good_password_clears_the_count(user):
    client = make_client()
    for _ in range(rx.LOGIN_MAX_FAILURES - 1):
        attempt(client, "wrong-password-1")
    assert attempt(client, PASSWORD).status_code == 302  # signed in
    assert rx._login_failures == {}
    # and the next wrong guess starts from one again, not from the lockout
    assert attempt(client, "wrong-password-1").status_code == 200


def test_another_account_is_not_locked(user):
    client = make_client()
    for _ in range(rx.LOGIN_MAX_FAILURES):
        attempt(client, "wrong-password-1")
    assert attempt(client, "wrong-password-1").status_code == 429
    assert rx._login_locked(USERNAME) is True
    assert rx._login_locked("someone-else") is False


def test_expired_entries_are_pruned_when_the_table_is_full(user):
    rx._login_failures.clear()
    for i in range(rx.LOGIN_MAX_TRACKED):
        rx._login_failures[f"stale{i}"] = (0, 1)  # lockout long over
    rx._register_login_failure("fresh-name")
    assert len(rx._login_failures) < rx.LOGIN_MAX_TRACKED
    assert rx._login_failures["fresh-name"][0] == 1


def test_stale_failure_counts_are_forgotten(user):
    # a few wrong guesses followed by silence should not keep the entry forever
    now = 1_000_000.0
    rx._login_failures.clear()
    rx._login_failures["quiet-user"] = (4, 0, now)
    rx._prune_login_failures(now + rx.LOGIN_LOCKOUT_SECONDS + 1)
    assert "quiet-user" not in rx._login_failures

    # a fresh count survives
    rx._login_failures["busy-user"] = (4, 0, now)
    rx._prune_login_failures(now + 1)
    assert "busy-user" in rx._login_failures


def test_the_lockout_says_how_long_to_wait(user):
    # A 429 without Retry-After leaves the browser guessing.
    client = make_client()
    for _ in range(5):
        attempt(client, "wrong-password")
    locked = attempt(client, PASSWORD)
    assert locked.status_code == 429
    header = locked.headers.get("Retry-After")
    assert header is not None and 0 < int(header) <= 300
    assert b"seconds" in locked.data
