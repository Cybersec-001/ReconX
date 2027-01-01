"""The failure table stays bounded even when every attempt is recent."""
import os
import time

os.environ.setdefault("SECRET_KEY", "test-secret-key")

import app as rx


def fresh_table(entries):
    rx._login_failures.clear()
    rx._login_failures.update(entries)


def test_the_table_stays_capped_when_every_entry_is_recent():
    now = time.time()
    # every attempt inside the lockout window, so the age-based prune keeps them
    fresh_table({f"name{i}": (1, 0, now - i / 1000) for i in range(rx.LOGIN_MAX_TRACKED)})
    rx._register_login_failure("newcomer")
    assert len(rx._login_failures) == rx.LOGIN_MAX_TRACKED
    assert "newcomer" in rx._login_failures
    # the oldest attempt made way, the most recent ones are untouched
    assert f"name{rx.LOGIN_MAX_TRACKED - 1}" not in rx._login_failures
    assert "name0" in rx._login_failures


def test_an_unlocked_name_goes_before_a_locked_one():
    now = time.time()
    entries = {f"name{i}": (1, 0, now - i / 1000) for i in range(rx.LOGIN_MAX_TRACKED - 1)}
    entries["locked-out"] = (0, now + rx.LOGIN_LOCKOUT_SECONDS, now)
    fresh_table(entries)
    rx._register_login_failure("newcomer")
    assert "locked-out" in rx._login_failures
    assert len(rx._login_failures) == rx.LOGIN_MAX_TRACKED


def test_a_locked_name_is_dropped_only_when_nothing_else_is_left():
    now = time.time()
    fresh_table({f"locked{i}": (0, now + 10 + i, now) for i in range(rx.LOGIN_MAX_TRACKED)})
    rx._register_login_failure("newcomer")
    assert len(rx._login_failures) == rx.LOGIN_MAX_TRACKED
    assert "newcomer" in rx._login_failures
    # the lock that would have ended soonest is the one given up
    assert "locked0" not in rx._login_failures
    assert "locked1" in rx._login_failures


def test_an_existing_name_does_not_trigger_an_eviction():
    now = time.time()
    fresh_table({f"name{i}": (1, 0, now - i / 1000) for i in range(rx.LOGIN_MAX_TRACKED)})
    rx._register_login_failure("name0")
    assert len(rx._login_failures) == rx.LOGIN_MAX_TRACKED
    assert rx._login_failures["name0"][0] == 2
