"""Tests run on a real PostgreSQL, in a database called cspm_test.

It is dropped and rebuilt on every run. The development database is never used.
AWS is simulated with moto, and fake keys stop any real AWS call.
"""

import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID, uuid4

import pytest

ROOT = Path(__file__).parents[1]


def _load_test_env() -> None:
    path = ROOT / ".env.test"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            name, separator, value = line.partition("=")
            if separator and not name.startswith("#"):
                os.environ.setdefault(name, value)


_load_test_env()
for _name in ("OWNER", "API", "WORKER"):
    _url = os.environ.get(f"TEST_{_name}_DATABASE_URL", "")
    if not _url.endswith("/cspm_test"):
        pytest.exit(f"TEST_{_name}_DATABASE_URL must point to cspm_test. See README.md.", 2)

# Set before the app is imported. These override .env.
os.environ.update(
    ENVIRONMENT="development",
    API_DATABASE_URL=os.environ["TEST_API_DATABASE_URL"],
    WORKER_DATABASE_URL=os.environ["TEST_WORKER_DATABASE_URL"],
    JWT_SECRET=secrets.token_hex(32),
    AWS_PRINCIPAL_ACCOUNT_ID="111122223333",
    AWS_ACCESS_KEY_ID="testing",
    AWS_SECRET_ACCESS_KEY="testing",
    AWS_SESSION_TOKEN="testing",
    AWS_EC2_METADATA_DISABLED="true",
)
os.environ.pop("AWS_PROFILE", None)

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, text  # noqa: E402

from app.core.db import api_engine, tenant_transaction, worker_engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import CloudAccount, TenantMember  # noqa: E402

PASSWORD = "correct horse battery"


@pytest.fixture(scope="session", autouse=True)
def database():
    admin_url = os.environ["TEST_ADMIN_DATABASE_URL"]
    admin = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as db:
        db.execute(text("DROP DATABASE IF EXISTS cspm_test WITH (FORCE)"))
        # Keep in step with CSPM-database/bootstrap.sql
        db.execute(text("CREATE DATABASE cspm_test OWNER cspm_owner"))
        db.execute(text("REVOKE ALL ON DATABASE cspm_test FROM PUBLIC"))
        db.execute(text("GRANT CONNECT ON DATABASE cspm_test TO cspm_app, cspm_worker"))
    admin.dispose()
    inner = create_engine(admin_url.rsplit("/", 1)[0] + "/cspm_test", isolation_level="AUTOCOMMIT")
    with inner.connect() as db:
        db.execute(text("REVOKE ALL ON SCHEMA public FROM PUBLIC"))
        db.execute(text("CREATE SCHEMA cspm AUTHORIZATION cspm_owner"))

    config = Config(str(ROOT.parent / "CSPM-database" / "alembic.ini"))
    config.attributes["url"] = os.environ["TEST_OWNER_DATABASE_URL"]
    config.attributes["configure_logging"] = False
    command.upgrade(config, "head")
    yield inner
    inner.dispose()
    api_engine().dispose()
    worker_engine().dispose()


@pytest.fixture(autouse=True)
def clean_queue(database):
    """Stop scans and failed sign-ins from one test affecting the next."""
    with database.connect() as db:
        db.execute(text("DELETE FROM cspm.scan_runs"))
        db.execute(text("DELETE FROM cspm.login_attempts"))


@dataclass
class Member:
    client: TestClient
    tenant_id: UUID
    user_id: UUID
    email: str

    def request(self, method: str, path: str, **kwargs):
        return self.client.request(method, f"/api/v1{path}", **kwargs)

    def get(self, path: str, **kwargs):
        return self.request("GET", path, **kwargs)

    def post(self, path: str, **kwargs):
        return self.request("POST", path, **kwargs)


def _member(client: TestClient, body: dict) -> Member:
    client.headers["Authorization"] = f"Bearer {body['accessToken']}"
    user = body["user"]
    return Member(client, UUID(user["tenantId"]), UUID(user["id"]), user["email"])


def register(organization: str = "Acme") -> Member:
    client = TestClient(app)
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": f"user-{uuid4().hex[:10]}@example.com",
            "fullName": "Test Owner",
            "organization": organization,
            "password": PASSWORD,
        },
    )
    assert response.status_code == 201, response.text
    return _member(client, response.json())


def join(owner: Member, role: str) -> Member:
    """Invite someone to the owner's organisation and accept as them."""
    invitation = owner.post(
        "/invitations", json={"email": f"{role}-{uuid4().hex[:10]}@example.com", "role": role}
    )
    assert invitation.status_code == 201, invitation.text
    client = TestClient(app)
    response = client.post(
        "/api/v1/auth/invitations/accept",
        json={
            "token": invitation.json()["token"],
            "fullName": f"Test {role}",
            "password": PASSWORD,
        },
    )
    assert response.status_code == 200, response.text
    return _member(client, response.json())


@pytest.fixture
def owner() -> Member:
    return register()


@pytest.fixture
def other_owner() -> Member:
    return register("Globex")


def add_account(member: Member, aws_id: str = "123456789012", **values) -> UUID:
    """Add a connected account directly, without calling AWS."""
    from datetime import UTC, datetime

    account = CloudAccount(
        **{
            "id": uuid4(),
            "tenant_id": member.tenant_id,
            "provider": "aws",
            "name": "Production",
            "provider_account_id": aws_id,
            "environment": "production",
            "scan_all_regions": False,
            "regions": ["us-east-1"],
            "status": "connected",
            "role_arn": f"arn:aws:iam::{aws_id}:role/VigilSecurityAudit",
            "trust_external_id": f"vigil-{uuid4().hex}",
            "connection_checks": [],
            "connection_checked_at": datetime.now(UTC),
            **values,
        }
    )
    with tenant_transaction(api_engine(), member.tenant_id, member.user_id) as db:
        assert db.query(TenantMember).count() >= 1
        db.add(account)
    return account.id
