"""Sign-in, sessions, roles and members."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import jwt
import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.config import get_settings
from app.main import app
from app.modules import auth, cloud_accounts, organization, security
from app.modules.auth import REFRESH_COOKIE
from tests.conftest import PASSWORD, add_account, join, register

LOGIN = "/api/v1/auth/login"
REFRESH = "/api/v1/auth/refresh"


def test_register_login_and_me(owner):
    client = TestClient(app)
    response = client.post(LOGIN, json={"email": owner.email.upper(), "password": PASSWORD})
    assert response.status_code == 200
    body = response.json()
    assert body["user"]["role"] == "owner"
    assert body["user"]["organization"] == "Acme"
    assert "password" not in response.text.lower()
    cookie = response.headers["set-cookie"].lower()
    for part in ("httponly", "samesite=strict", "path=/api/v1/auth"):
        assert part in cookie
    assert owner.get("/auth/me").json()["email"] == owner.email


def test_the_cookie_is_secure_in_production(owner, monkeypatch):
    monkeypatch.setattr(get_settings(), "environment", "production")
    response = TestClient(app).post(LOGIN, json={"email": owner.email, "password": PASSWORD})
    assert "secure" in response.headers["set-cookie"].lower()


def test_wrong_password_and_unknown_email_look_the_same(owner):
    client = TestClient(app)
    wrong = client.post(LOGIN, json={"email": owner.email, "password": "not the password"})
    unknown = client.post(
        LOGIN, json={"email": f"{uuid4().hex}@example.com", "password": "not the password"}
    )
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_guessing_is_blocked_even_with_the_right_password(owner):
    client = TestClient(app)
    for _ in range(10):
        client.post(LOGIN, json={"email": owner.email, "password": "wrong"})
    response = client.post(LOGIN, json={"email": owner.email, "password": PASSWORD})
    assert response.status_code == 429
    assert response.headers["retry-after"] == "900"


def test_weak_passwords_are_rejected_and_never_echoed():
    response = TestClient(app).post(
        "/api/v1/auth/register",
        json={
            "email": "a@example.com",
            "fullName": "A",
            "organization": "Acme",
            "password": "hunter2",
        },
    )
    assert response.status_code == 422
    assert "hunter2" not in response.text


def test_an_email_can_only_register_once(owner):
    response = TestClient(app).post(
        "/api/v1/auth/register",
        json={
            "email": owner.email.upper(),
            "fullName": "A",
            "organization": "Other",
            "password": PASSWORD,
        },
    )
    assert response.status_code == 409


def _token(owner, secret=None, algorithm="HS256", **changes):
    now = datetime.now(UTC)
    claims = {
        "iss": "cspm-api",
        "sub": str(owner.user_id),
        "tid": str(owner.tenant_id),
        "iat": now,
        "exp": now + timedelta(minutes=5),
        **changes,
    }
    key = secret if secret is not None else get_settings().jwt_secret.get_secret_value()
    return jwt.encode(claims, key, algorithm)


def test_bad_tokens_are_rejected(owner, other_owner):
    past = datetime.now(UTC) - timedelta(minutes=1)
    bad = {
        "missing": None,
        "garbage": "abc",
        "wrong key": _token(owner, secret="x" * 40),
        "unsigned": _token(owner, secret="", algorithm="none"),
        "expired": _token(owner, exp=past),
        "wrong issuer": _token(owner, iss="someone-else"),
        # Correctly signed, but for a tenant the user isn't a member of
        "other tenant": _token(owner, tid=str(other_owner.tenant_id)),
    }
    for name, token in bad.items():
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        response = TestClient(app).get("/api/v1/findings", headers=headers)
        assert response.status_code == 401, name


def test_refresh_replaces_the_token(owner):
    first = owner.client.cookies[REFRESH_COOKIE]
    response = owner.client.post(REFRESH)
    assert response.status_code == 200
    assert response.json()["user"]["email"] == owner.email
    assert owner.client.cookies[REFRESH_COOKIE] != first


def _refresh_with(token: str):
    return TestClient(app).post(REFRESH, headers={"Cookie": f"{REFRESH_COOKIE}={token}"})


def test_a_reload_that_loses_the_response_stays_signed_in(owner):
    old = owner.client.cookies[REFRESH_COOKIE]
    assert _refresh_with(old).status_code == 200
    assert _refresh_with(old).status_code == 200  # within the grace period


def test_reusing_an_old_token_ends_the_whole_session(owner, database):
    old = owner.client.cookies[REFRESH_COOKIE]
    assert owner.client.post(REFRESH).status_code == 200
    newest = owner.client.cookies[REFRESH_COOKIE]
    with database.connect() as db:
        db.execute(
            text(
                "UPDATE cspm.auth_sessions SET rotated_at = now() - interval '5 minutes'"
                " WHERE rotated_at IS NOT NULL AND user_id = :user"
            ),
            {"user": owner.user_id},
        )
    assert _refresh_with(old).status_code == 401
    # The thief and the real user are both signed out
    assert _refresh_with(newest).status_code == 401


def test_logout_ends_the_session(owner):
    token = owner.client.cookies[REFRESH_COOKIE]
    assert owner.client.post("/api/v1/auth/logout").status_code == 204
    assert _refresh_with(token).status_code == 401
    actions = [e["action"] for e in owner.get("/audit-logs").json()["items"]]
    assert "auth.signed_out" in actions


def test_only_token_hashes_are_stored(owner, database):
    token = owner.client.cookies[REFRESH_COOKIE]
    with database.connect() as db:
        hashes = db.scalars(text("SELECT token_hash FROM cspm.auth_sessions")).all()
        password = db.scalar(
            text("SELECT password_hash FROM cspm.users WHERE id = :id"), {"id": owner.user_id}
        )
    assert token.encode() not in hashes
    assert all(len(h) == 32 for h in hashes)
    assert password.startswith("$argon2id$")


# ---------------------------------------------------------------- roles

# (method, path, body, roles allowed). {id} doesn't exist, so an allowed call
# gets 404, or 2xx. A role that isn't allowed always gets 403.
EVERYONE = {"owner", "admin", "analyst", "viewer"}
STAFF = EVERYONE - {"viewer"}
ADMINS = {"owner", "admin"}
SETTINGS = {"name": "New name", "environment": "staging", "scanAllRegions": True}
MATRIX = [
    ("GET", "/dashboard/summary", None, EVERYONE),
    ("GET", "/cloud-accounts", None, EVERYONE),
    ("GET", "/assets", None, EVERYONE),
    ("GET", "/findings", None, EVERYONE),
    ("GET", "/compliance", None, EVERYONE),
    ("GET", "/alerts", None, EVERYONE),
    ("GET", "/remediations", None, EVERYONE),
    ("GET", "/scans", None, EVERYONE),
    ("GET", "/scans/{id}", None, EVERYONE),
    ("POST", "/alerts/read", {"ids": "all"}, EVERYONE),
    ("POST", "/scans", None, STAFF),
    ("POST", "/cloud-accounts/{id}/scans", None, STAFF),
    ("PATCH", "/findings/{id}/status", {"status": "in_progress"}, STAFF),
    ("GET", "/members", None, STAFF),
    ("POST", "/cloud-accounts/aws/setup", None, ADMINS),
    ("PATCH", "/cloud-accounts/{id}", SETTINGS, ADMINS),
    ("DELETE", "/cloud-accounts/{id}", None, ADMINS),
    ("POST", "/cloud-accounts/{id}/test-connection", None, ADMINS),
    ("PATCH", "/members/{id}", {"role": "viewer"}, ADMINS),
    ("DELETE", "/members/{id}", None, ADMINS),
    ("GET", "/invitations", None, ADMINS),
    ("GET", "/audit-logs", None, ADMINS),
]


def test_each_role_can_do_only_what_it_should():
    owner = register()
    people = {"owner": owner, **{r: join(owner, r) for r in ("admin", "analyst", "viewer")}}
    for method, path, body, allowed in MATRIX:
        for role, person in people.items():
            response = person.request(method, path.replace("{id}", str(uuid4())), json=body)
            if role in allowed:
                assert response.status_code in (200, 201, 202, 204, 404), (role, method, path)
            else:
                assert response.status_code == 403, (role, method, path)


PUBLIC_ROUTES = {
    "register",
    "login",
    "refresh",
    "logout",
    "look_up_invitation",
    "accept_invitation",
    "download_template",
}
SIGNED_IN_ROUTES = {"me", "switch_organization"}


def _permission(dependant) -> str | None:
    for dependency in dependant.dependencies:
        found = getattr(dependency.call, "required_permission", None) or _permission(dependency)
        if found:
            return found
    return None


def test_every_route_requires_a_permission(database):
    """A new route can't be left open by accident."""
    with database.connect() as db:
        known = set(db.scalars(text("SELECT DISTINCT unnest(permissions) FROM cspm.roles")))
    routes = [
        route
        for module in (auth, organization, cloud_accounts, security)
        for route in module.router.routes
        if isinstance(route, APIRoute)
    ]
    assert len(routes) > 30
    unprotected = {r.name for r in routes if _permission(r.dependant) is None}
    assert unprotected == PUBLIC_ROUTES | SIGNED_IN_ROUTES
    assert {_permission(r.dependant) for r in routes} - {None} <= known


# ---------------------------------------------------------------- members


def _member_id(owner, person):
    members = owner.get("/members").json()["items"]
    return next(m["id"] for m in members if m["userId"] == str(person.user_id))


def test_role_changes_and_removal_take_effect_at_once(owner):
    person = join(owner, "admin")
    member_id = _member_id(owner, person)
    assert person.get("/audit-logs").status_code == 200
    owner.request("PATCH", f"/members/{member_id}", json={"role": "viewer"})
    assert person.get("/audit-logs").status_code == 403
    owner.request("DELETE", f"/members/{member_id}")
    assert person.get("/findings").status_code == 401  # with the same access token
    assert person.client.post(REFRESH).status_code == 401


def test_admins_cannot_create_or_change_owners(owner):
    admin = join(owner, "admin")
    owner_member, own_member = _member_id(owner, owner), _member_id(owner, admin)
    attempts = [
        ("PATCH", f"/members/{own_member}", {"role": "owner"}),
        ("PATCH", f"/members/{owner_member}", {"role": "viewer"}),
        ("DELETE", f"/members/{owner_member}", None),
        ("POST", "/invitations", {"email": "new@example.com", "role": "owner"}),
    ]
    for method, path, body in attempts:
        assert admin.request(method, path, json=body).status_code == 403, (method, path)


@pytest.mark.parametrize("method", ["PATCH", "DELETE"])
def test_the_last_owner_cannot_be_removed(owner, method):
    path = f"/members/{_member_id(owner, owner)}"
    body = {"role": "viewer"} if method == "PATCH" else None
    response = owner.request(method, path, json=body)
    assert response.status_code == 409
    assert response.json()["code"] == "last_owner"
    assert owner.get("/auth/me").json()["role"] == "owner"


def test_members_of_another_tenant_cannot_be_changed(owner, other_owner):
    member_id = _member_id(owner, owner)
    assert other_owner.request("DELETE", f"/members/{member_id}").status_code == 404


def test_invitations_work_once(owner):
    created = owner.post("/invitations", json={"email": "Once@Example.com", "role": "viewer"})
    token = created.json()["token"]
    assert token not in owner.get("/invitations").text
    assert token not in owner.get("/audit-logs").text
    client = TestClient(app)
    found = client.post("/api/v1/auth/invitations/lookup", json={"token": token})
    assert found.json() == {"email": "once@example.com", "organization": "Acme"}
    accept = {"token": token, "fullName": "Once", "password": PASSWORD}
    url = "/api/v1/auth/invitations/accept"
    assert client.post(url, json=accept).status_code == 200
    assert client.post(url, json=accept).status_code == 404


def test_an_existing_user_needs_their_password_to_join(owner, other_owner):
    created = owner.post("/invitations", json={"email": other_owner.email, "role": "analyst"})
    body = {"token": created.json()["token"], "password": "a different password"}
    url = "/api/v1/auth/invitations/accept"
    assert TestClient(app).post(url, json=body).status_code == 401
    body["password"] = PASSWORD
    joined = TestClient(app).post(url, json=body)
    assert joined.status_code == 200
    assert joined.json()["user"]["role"] == "analyst"
    assert len(joined.json()["user"]["memberships"]) == 2


def test_a_member_of_two_tenants_only_sees_the_current_one(owner, other_owner):
    add_account(owner, name="Acme account")
    add_account(other_owner, name="Globex account")
    created = owner.post("/invitations", json={"email": other_owner.email, "role": "viewer"})
    TestClient(app).post(
        "/api/v1/auth/invitations/accept",
        json={"token": created.json()["token"], "password": PASSWORD},
    )

    def names(person):
        return [a["name"] for a in person.get("/cloud-accounts").json()["items"]]

    assert names(other_owner) == ["Globex account"]
    assert other_owner.get("/members").json()["total"] == 1

    switched = other_owner.post(
        "/auth/switch-organization", json={"tenantId": str(owner.tenant_id)}
    )
    assert switched.status_code == 200
    other_owner.client.headers["Authorization"] = f"Bearer {switched.json()['accessToken']}"
    assert names(other_owner) == ["Acme account"]
    # A viewer here, although an owner of the other organisation
    assert other_owner.post("/cloud-accounts/aws/setup").status_code == 403


def test_you_cannot_switch_to_an_organisation_you_are_not_in(owner, other_owner):
    response = owner.post(
        "/auth/switch-organization", json={"tenantId": str(other_owner.tenant_id)}
    )
    assert response.status_code == 404


def test_only_listed_origins_can_call_the_api_from_a_browser():
    client = TestClient(app)
    ask = {"Access-Control-Request-Method": "POST"}
    good = client.options(REFRESH, headers={"Origin": "http://localhost:5173", **ask})
    bad = client.options(REFRESH, headers={"Origin": "https://evil.example", **ask})
    assert good.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "access-control-allow-origin" not in bad.headers
