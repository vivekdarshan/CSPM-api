"""Append-only audit log. Never put secrets or credentials in details."""

from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import insert
from sqlalchemy.orm import Session

from app.core.context import RequestContext
from app.models import AuditLog


def write_audit(
    db: Session,
    tenant_id: UUID,
    action: str,
    *,
    actor_name: str,
    actor_id: UUID | None = None,
    target_type: str | None = None,
    target_id: object = None,
    ip: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    # A plain insert with no RETURNING: the worker can add entries, not read them
    db.execute(
        insert(AuditLog.__table__)
        .inline()
        .values(
            id=uuid4(),
            tenant_id=tenant_id,
            actor_id=actor_id,
            actor_name=actor_name,
            action=action,
            target_type=target_type,
            target_id=None if target_id is None else str(target_id),
            ip=ip,
            details=details or {},
        )
    )


def audit(
    ctx: RequestContext,
    action: str,
    target_type: str | None = None,
    target_id: object = None,
    **details: Any,
) -> None:
    """Record something the signed-in user did, in their current transaction."""
    write_audit(
        ctx.db,
        ctx.tenant_id,
        action,
        actor_id=ctx.user_id,
        actor_name=ctx.user_name,
        target_type=target_type,
        target_id=target_id,
        ip=ctx.ip,
        details=details,
    )
