"""Every response carries the headers that stop a browser guessing."""
import os

os.environ.setdefault("SECRET_KEY", "test-secret-key")

import pytest

import app as rx

EXPECTED = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


@pytest.fixture()
def client():
    rx.limiter.reset()
    rx.app.config["TESTING"] = True
    return rx.app.test_client()


def test_landing_page_carries_the_headers(client):
    resp = client.get("/")
    for name, value in EXPECTED.items():
        assert resp.headers[name] == value


def test_redirect_and_error_keep_the_headers(client):
    redirected = client.get("/workspace")
    assert redirected.status_code in (301, 302)
    for name, value in EXPECTED.items():
        assert redirected.headers[name] == value

    missing = client.get("/no-such-page")
    assert missing.status_code == 404
    for name, value in EXPECTED.items():
        assert missing.headers[name] == value


def test_post_without_a_csrf_token_keeps_the_headers(client):
    refused = client.post("/login", data={"username": "x", "password": "y"})
    assert refused.status_code == 400
    for name, value in EXPECTED.items():
        assert refused.headers[name] == value
