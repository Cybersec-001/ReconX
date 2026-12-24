"""Admin area: health probe, role gating and the protected admin account."""
import os

os.environ.setdefault("SECRET_KEY", "test-secret-key")
os.environ.setdefault("ADMIN_USERNAME", "adm-protected-account")

import pytest

import app as rx

PROTECTED = "adm-protected-account"
ADMIN = "adm_test_admin"
NORMAL = "adm_test_user"


@pytest.fixture()
def users():
    with rx.app.app_context():
        for name in (ADMIN, NORMAL):
            existing = rx.User.query.filter_by(username=name).first()
            if existing:
                rx.db.session.delete(existing)
        rx.db.session.commit()
        admin = rx.User(username=ADMIN, is_admin=True)
        admin.set_password("pass1234")
        normal = rx.User(username=NORMAL)
        normal.set_password("pass1234")
        rx.db.session.add_all([admin, normal])
        rx.db.session.commit()
        protected = rx.User.query.filter_by(username=PROTECTED).first()
        if protected is None:
            protected = rx.User(username=PROTECTED)
            protected.set_password("pass1234")
            rx.db.session.add(protected)
            rx.db.session.commit()
        yield {"admin": admin.id, "normal": normal.id, "protected": protected.id}


def client_as(user_id):
    rx.app.config["TESTING"] = True
    client = rx.app.test_client()
    with client.session_transaction() as sess:
        sess["_user_id"] = str(user_id)
        sess["_csrf"] = "test-csrf"
    return client


def post(client, url):
    return client.post(url, data={"csrf_token": "test-csrf"})


def is_active(user_id):
    with rx.app.app_context():
        return rx.User.query.get(user_id).is_active


def test_health_reports_ok():
    rx.app.config["TESTING"] = True
    resp = rx.app.test_client().get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok", "database": "ok"}


def test_health_reports_a_broken_database(monkeypatch):
    class BrokenQuery:
        @staticmethod
        def limit(*_args):
            raise RuntimeError("database is gone")

    class BrokenUser:
        query = BrokenQuery()

    # replacing the model (not its query descriptor) avoids touching the app context
    monkeypatch.setattr(rx, "User", BrokenUser)
    rx.app.config["TESTING"] = True
    resp = rx.app.test_client().get("/health")
    assert resp.status_code == 503
    assert resp.get_json() == {"status": "degraded", "database": "error"}


def test_anonymous_is_sent_to_login(users):
    rx.app.config["TESTING"] = True
    resp = rx.app.test_client().get("/admin")
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_non_admin_cannot_open_admin_or_toggle(users):
    client = client_as(users["normal"])
    assert client.get("/admin").status_code == 302
    before = is_active(users["normal"])
    assert post(client, f"/admin/user/{users['admin']}/toggle").status_code == 302
    assert is_active(users["admin"]) is True
    assert is_active(users["normal"]) == before


def test_admin_toggles_a_user(users):
    client = client_as(users["admin"])
    assert is_active(users["normal"]) is True
    resp = post(client, f"/admin/user/{users['normal']}/toggle")
    assert resp.status_code == 302
    assert is_active(users["normal"]) is False
    post(client, f"/admin/user/{users['normal']}/toggle")
    assert is_active(users["normal"]) is True


def test_protected_admin_account_cannot_be_toggled_or_deleted(users):
    client = client_as(users["admin"])
    before = is_active(users["protected"])
    post(client, f"/admin/user/{users['protected']}/toggle")
    assert is_active(users["protected"]) == before
    post(client, f"/admin/user/{users['protected']}/delete")
    with rx.app.app_context():
        assert rx.User.query.get(users["protected"]) is not None


def test_admin_can_delete_a_normal_user(users):
    client = client_as(users["admin"])
    resp = post(client, f"/admin/user/{users['normal']}/delete")
    assert resp.status_code == 302
    with rx.app.app_context():
        assert rx.User.query.get(users["normal"]) is None


def test_deleting_a_user_drops_their_cached_reports(users):
    client = client_as(users["admin"])
    with rx.app.app_context():
        rx.scan_reports["keep"] = (users["admin"], {"whois_data": {}})
        rx.scan_reports["drop"] = (users["normal"], {"whois_data": {}})
    assert post(client, f"/admin/user/{users['normal']}/delete").status_code == 302
    assert "drop" not in rx.scan_reports
    assert "keep" in rx.scan_reports
    rx.scan_reports.pop("keep", None)


def test_admin_list_is_ordered_by_id(users):
    client = client_as(users["admin"])
    resp = client.get("/admin")
    assert resp.status_code == 200
    # the fixture creates the admin before the normal user, so ids must ascend
    body = resp.data.decode()
    assert body.index(ADMIN) < body.index(NORMAL)
    again = client.get("/admin").data.decode()
    assert again == body


def test_admin_cannot_deactivate_or_delete_themselves(users):
    client = client_as(users["admin"])
    assert post(client, f"/admin/user/{users['admin']}/toggle").status_code == 302
    assert is_active(users["admin"]) is True
    assert post(client, f"/admin/user/{users['admin']}/delete").status_code == 302
    with rx.app.app_context():
        assert rx.User.query.get(users["admin"]) is not None


def test_deactivated_user_is_not_loaded_from_a_session(users):
    # Flask-Login reloads the user on every request, so a deactivated account
    # must stop resolving - otherwise an open browser session keeps working.
    admin = client_as(users["admin"])
    assert post(admin, f"/admin/user/{users['normal']}/toggle").status_code == 302
    assert rx.load_user(users["normal"]) is None
    assert rx.load_user(users["admin"]) is not None


def test_deleting_a_user_drops_their_cached_report(users, monkeypatch):
    # The report cache stores (owner_id, data, stored_at). Unpacking it as a
    # pair used to raise, so deleting a user with a cached scan returned 500.
    reports = {f"keep-{users['admin']}": (users["admin"], {}, 0.0)}
    monkeypatch.setattr(rx, "scan_reports", reports)
    reports[f"gone-{users['normal']}"] = (users["normal"], {}, 0.0)

    client = client_as(users["admin"])
    assert post(client, f"/admin/user/{users['normal']}/delete").status_code == 302
    assert f"gone-{users['normal']}" not in rx.scan_reports
    assert f"keep-{users['admin']}" in rx.scan_reports
