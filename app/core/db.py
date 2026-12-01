"""Database sessions that always carry the current tenant.

The tenant and user are set for one transaction at a time, so they cannot leak
to the next request through the connection pool. PostgreSQL's Row-Level
Security policies read them. With no tenant set, tenant tables look empty.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache
from uuid import UUID

from pydantic import SecretStr
from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session

from app.config import get_settings


def _make_engine(url: SecretStr | None, name: str) -> Engine:
    if url is None:
        raise RuntimeError(f"{name} is not set")
    return create_engine(
        url.get_secret_value(),
        pool_pre_ping=True,
        pool_size=10,
        connect_args={
            "connect_timeout": 10,
            "options": "-c timezone=UTC -c statement_timeout=60000"
            " -c idle_in_transaction_session_timeout=120000",
        },
    )


@lru_cache
def api_engine() -> Engine:
    return _make_engine(get_settings().api_database_url, "API_DATABASE_URL")


@lru_cache
def worker_engine() -> Engine:
    return _make_engine(get_settings().worker_database_url, "WORKER_DATABASE_URL")


class TenantSession(Session):
    """Create with new_session() so the tenant is always set."""


@event.listens_for(TenantSession, "after_begin")
def _set_context(session, _transaction, connection):
    # The final "true" limits both values to this transaction
    connection.execute(
        text(
            "SELECT set_config('app.tenant_id', :tenant, true),"
            " set_config('app.user_id', :user, true)"
        ),
        {
            "tenant": str(session.info.get("tenant_id") or ""),
            "user": str(session.info.get("user_id") or ""),
        },
    )


def new_session(
    engine: Engine, tenant_id: UUID | None = None, user_id: UUID | None = None
) -> TenantSession:
    return TenantSession(
        engine,
        expire_on_commit=False,
        info={"tenant_id": tenant_id, "user_id": user_id},
    )


@contextmanager
def tenant_transaction(
    engine: Engine, tenant_id: UUID | None, user_id: UUID | None = None
) -> Iterator[TenantSession]:
    """One transaction, committed on success."""
    with new_session(engine, tenant_id, user_id) as session, session.begin():
        yield session
