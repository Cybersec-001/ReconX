"""A scan stops spending time on sources once its budget is gone."""
import os
import time

os.environ.setdefault("SECRET_KEY", "test-secret-key")

import pytest

import app as rx
from tests.test_workspace_post import client_for, post_workspace, user  # noqa: F401

VALID = dict(domain="example.com", email="a@example.com",
             url="https://example.com", ip="93.184.216.34")


@pytest.fixture()
def slow_first_lookup(monkeypatch):
    monkeypatch.setattr(rx, "SCAN_BUDGET_SECONDS", 0.05)

    def slow_whois(domain):
        time.sleep(0.1)
        return "whois for " + domain

    monkeypatch.setattr(rx, "get_whois_data", slow_whois)
    for name in ("validate_email", "get_website_title", "get_ip_geolocation",
                 "get_shodan_scan", "get_crt_subdomains", "get_wayback_urls"):
        monkeypatch.setattr(rx, name, lambda *a, **k: pytest.fail(f"{name} should have been skipped"))


def test_later_sources_are_skipped_once_the_budget_is_spent(user, slow_first_lookup):
    resp = post_workspace(user)
    body = resp.data.decode()
    assert resp.status_code == 200
    assert "whois for example.com" in body
    assert "Skipped: the scan ran out of time" in body


def test_a_fast_scan_runs_every_source(user, monkeypatch):
    monkeypatch.setattr(rx, "SCAN_BUDGET_SECONDS", 30)
    for name in ("get_whois_data", "validate_email", "get_website_title",
                 "get_ip_geolocation", "get_shodan_scan", "get_crt_subdomains",
                 "get_wayback_urls"):
        monkeypatch.setattr(rx, name, lambda *a, **k: "ran")
    body = post_workspace(user).data.decode()
    assert "Skipped: the scan ran out of time" not in body
