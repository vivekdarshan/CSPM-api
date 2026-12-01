"""One tenant must never see or change another's data, even through raw SQL."""

from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.core.db import api_engine, tenant_transaction, worker_engine
from tests.conftest import add_account
from tests.helpers import OFF, bucket, discovery, scan

TENANT_TABLES = """
    SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'cspm' AND c.relkind = 'r'
      AND EXISTS (SELECT 1 FROM pg_attribute a
                  WHERE a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped)
"""


def as_tenant(tenant_id, user_id=None, engine=None):
    return tenant_transaction(engine or api_engine(), tenant_id, user_id)


@pytest.fixture
def victim(owner):
    """A tenant with data in every screen's tables."""
    account_id = add_account(owner)
    public = bucket(publicPolicy=True, effectiveBlock=OFF, bucketBlock=OFF)
    assert scan(owner.tenant_id, account_id, discovery(public)) == "succeeded"
    owner.account_id = account_id
    owner.asset_id = owner.get("/assets").json()["items"][0]["id"]
    owner.finding_id = owner.get("/findings").json()["items"][0]["id"]
    return owner


def test_every_tenant_table_enforces_rls(database):
    with database.connect() as db:
        tables = db.execute(text(TENANT_TABLES)).all()
    assert len(tables) >= 16
    assert [t.relname for t in tables if not (t.relrowsecurity and t.relforcerowsecurity)] == []


def test_database_logins_cannot_bypass_rls(database):
    with database.connect() as db:
        roles = db.execute(
            text(
                "SELECT rolname, rolsuper, rolbypassrls, rolcreaterole FROM pg_roles"
                " WHERE rolname LIKE 'cspm_%'"
            )
        ).all()
        owned = db.execute(
            text(
                "SELECT count(*) FROM pg_tables WHERE schemaname = 'cspm'"
                " AND tableowner <> 'cspm_owner'"
            )
        ).scalar()
        memberships = db.execute(
            text(
                "SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member"
                " WHERE r.rolname IN ('cspm_app', 'cspm_worker')"
            )
        ).scalar()
    assert len(roles) == 4
    assert not any(r.rolsuper or r.rolbypassrls or r.rolcreaterole for r in roles)
    assert owned == 0
    assert memberships == 0


def test_screens_show_only_your_own_data(victim, other_owner):
    for path in ("/cloud-accounts", "/assets", "/findings", "/alerts"):
        assert victim.get(path).json()["total"] >= 1, path
        assert other_owner.get(path).json()["total"] == 0, path
    assert other_owner.get("/dashboard/summary").json()["totalAssets"] == 0
    assert other_owner.get("/dashboard/trend").json() == []
    controls = other_owner.get("/compliance").json()["controls"]
    assert all(not c["failingFindingIds"] for c in controls)
    audit = other_owner.get("/audit-logs").json()["items"]
    assert all("scan" not in entry["action"] for entry in audit)


def test_known_ids_from_another_tenant_look_missing(victim, other_owner):
    account, finding = victim.account_id, victim.finding_id
    settings = {"name": "Mine now", "environment": "staging", "scanAllRegions": True}
    attempts = [
        ("GET", f"/cloud-accounts/{account}", None),
        ("PATCH", f"/cloud-accounts/{account}", settings),
        ("DELETE", f"/cloud-accounts/{account}", None),
        ("POST", f"/cloud-accounts/{account}/test-connection", None),
        ("GET", f"/cloud-accounts/{account}/scans", None),
        ("POST", f"/cloud-accounts/{account}/scans", None),
        ("GET", f"/assets/{victim.asset_id}", None),
        ("GET", f"/findings/{finding}", None),
        ("PATCH", f"/findings/{finding}/status", {"status": "in_progress"}),
    ]
    for method, path, body in attempts:
        response = other_owner.request(method, path, json=body)
        assert response.status_code == 404, f"{method} {path}: {response.text}"
    assert victim.get(f"/cloud-accounts/{account}").json()["name"] == "Production"
    assert victim.get(f"/findings/{finding}").json()["status"] == "open"


def test_filtering_by_another_tenants_account_returns_nothing(victim, other_owner):
    for path in ("/assets", "/findings"):
        response = other_owner.get(path, params={"accountId": str(victim.account_id)})
        assert response.json()["total"] == 0


def _readable_tables(db):
    return db.scalars(
        text(
            "SELECT DISTINCT table_name FROM information_schema.column_privileges"
            " WHERE table_schema = 'cspm' AND grantee = current_user"
            " AND privilege_type = 'SELECT' AND column_name = 'tenant_id'"
        )
    ).all()


@pytest.mark.parametrize("engine", [api_engine, worker_engine])
def test_raw_sql_without_a_tenant_sees_nothing(victim, engine):
    with as_tenant(None, engine=engine()) as db:
        tables = _readable_tables(db)
        assert len(tables) >= 8
        for table in tables:
            assert db.scalar(text(f"SELECT count(tenant_id) FROM cspm.{table}")) == 0, table


@pytest.mark.parametrize("engine", [api_engine, worker_engine])
def test_raw_sql_as_another_tenant_sees_nothing(victim, other_owner, engine):
    with as_tenant(other_owner.tenant_id, engine=engine()) as db:
        for table in _readable_tables(db):
            rows = db.scalar(
                text(f"SELECT count(tenant_id) FROM cspm.{table} WHERE tenant_id = :victim"),
                {"victim": victim.tenant_id},
            )
            assert rows == 0, table


def test_raw_sql_cannot_write_to_another_tenant(victim, other_owner):
    with as_tenant(other_owner.tenant_id) as db:
        updated = db.execute(text("UPDATE cspm.findings SET status = 'suppressed'"))
        assert updated.rowcount == 0
    with (
        pytest.raises(DBAPIError, match="row-level security"),
        as_tenant(other_owner.tenant_id) as db,
    ):
        db.execute(
            text(
                "INSERT INTO cspm.alerts (tenant_id, type, title, message)"
                " VALUES (:victim, 'scan_failed', 'x', 'x')"
            ),
            {"victim": victim.tenant_id},
        )


def test_rows_cannot_point_at_another_tenants_rows(victim, other_owner):
    """Foreign key checks ignore RLS, so the keys must include the tenant."""
    with pytest.raises(DBAPIError, match="foreign key"), as_tenant(other_owner.tenant_id) as db:
        db.execute(
            text(
                "INSERT INTO cspm.scan_runs (id, tenant_id, cloud_account_id, trigger)"
                " VALUES (:id, :mine, :theirs, 'manual')"
            ),
            {"id": uuid4(), "mine": other_owner.tenant_id, "theirs": victim.account_id},
        )


def test_every_foreign_key_between_tenant_tables_includes_the_tenant(database):
    with database.connect() as db:
        unsafe = db.execute(
            text(
                """
                SELECT c.conrelid::regclass::text AS child, c.conname
                FROM pg_constraint c
                JOIN pg_attribute parent_col ON parent_col.attrelid = c.confrelid
                     AND parent_col.attname = 'tenant_id'
                JOIN pg_attribute child_col ON child_col.attrelid = c.conrelid
                     AND child_col.attname = 'tenant_id'
                WHERE c.contype = 'f' AND c.connamespace = 'cspm'::regnamespace
                  AND NOT (child_col.attnum = ANY (c.conkey))
                """
            )
        ).all()
    assert unsafe == []


def test_the_tenant_does_not_leak_through_the_connection_pool(victim):
    api_engine().dispose()  # leaves one connection in the pool, so it's reused
    with as_tenant(victim.tenant_id) as db:
        pid = db.scalar(text("SELECT pg_backend_pid()"))
        assert db.scalar(text("SELECT count(*) FROM cspm.findings")) >= 1
    with api_engine().connect() as connection:
        # The same database connection, reused with no tenant set
        assert connection.scalar(text("SELECT pg_backend_pid()")) == pid
        assert connection.scalar(text("SELECT count(*) FROM cspm.findings")) == 0


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT password_hash FROM cspm.users",
        "SELECT * FROM cspm.auth_sessions",
        "SELECT * FROM cspm.login_attempts",
        "UPDATE cspm.audit_logs SET action = 'x'",
        "DELETE FROM cspm.audit_logs",
        "TRUNCATE cspm.findings",
        "INSERT INTO cspm.tenant_members (tenant_id, user_id, role_key)"
        " SELECT tenant_id, user_id, 'owner' FROM cspm.tenant_members",
        "UPDATE cspm.roles SET permissions = '{}'",
        "ALTER TABLE cspm.findings DISABLE ROW LEVEL SECURITY",
        "SET ROLE cspm_owner",
        "SET ROLE cspm_definer",
        "SELECT * FROM cspm.worker_claim_scan('x', interval '1 minute', 3)",
    ],
)
def test_the_api_login_is_denied(owner, statement):
    with (
        pytest.raises(DBAPIError, match=r"permission denied|must be owner"),
        as_tenant(owner.tenant_id, owner.user_id) as db,
    ):
        db.execute(text(statement))


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT * FROM cspm.users",
        "SELECT * FROM cspm.audit_logs",
        "SELECT * FROM cspm.auth_find_user('a@example.com')",
        "DELETE FROM cspm.cloud_accounts",
        "UPDATE cspm.cloud_accounts SET role_arn = 'x'",
    ],
)
def test_the_worker_login_is_denied(owner, statement):
    with (
        pytest.raises(DBAPIError, match="permission denied"),
        as_tenant(owner.tenant_id, engine=worker_engine()) as db,
    ):
        db.execute(text(statement))


def test_privileged_functions_are_not_public_and_pin_their_search_path(database):
    with database.connect() as db:
        functions = db.execute(
            text(
                """
                SELECT p.proname, p.proconfig, pg_get_userbyid(p.proowner) AS owner,
                       coalesce((SELECT bool_or(a.grantee = 0) FROM aclexplode(p.proacl) a),
                                p.proacl IS NULL) AS public
                FROM pg_proc p
                WHERE p.pronamespace = 'cspm'::regnamespace AND p.prosecdef
                """
            )
        ).all()
    assert len(functions) == 11
    for f in functions:
        assert f.owner == "cspm_definer", f.proname
        assert not f.public, f.proname
        assert any(c.startswith("search_path=pg_catalog") for c in f.proconfig), f.proname
