"""Who is calling, for which tenant, and what they may do.

Use `require("permission")` on every tenant route. It returns a RequestContext
whose database session only sees that tenant's rows.
"""

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Annotated
from uuid import UUID

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select

from app.core.db import TenantSession, api_engine, new_session
from app.core.errors import ApiError
from app.core.security import read_access_token
from app.models import Role, TenantMember, User

_bearer = HTTPBearer(auto_error=False, description="Access token from /auth/login")


@dataclass
class RequestContext:
    db: TenantSession
    user_id: UUID
    user_name: str
    tenant_id: UUID
    role: str
    permissions: frozenset[str]
    ip: str


def client_ip(request: Request) -> str:
    # Behind a load balancer, start uvicorn with --proxy-headers and
    # --forwarded-allow-ips=<balancer>, so this is the real client
    return request.client.host if request.client else "unknown"


def _not_signed_in() -> ApiError:
    return ApiError(
        401, "not_authenticated", "Sign in to continue.", {"WWW-Authenticate": "Bearer"}
    )


def get_context(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> Iterator[RequestContext]:
    claims = read_access_token(credentials.credentials) if credentials else None
    if claims is None:
        raise _not_signed_in()
    with new_session(api_engine(), claims.tenant_id, claims.user_id) as db:
        # Checked on every request, so removing someone or changing their role
        # takes effect at once instead of when their token expires
        row = db.execute(
            select(User.full_name, Role.key, Role.permissions)
            .join(TenantMember, TenantMember.user_id == User.id)
            .join(Role, Role.key == TenantMember.role_key)
            .where(
                User.id == claims.user_id,
                User.is_active,
                TenantMember.tenant_id == claims.tenant_id,
            )
        ).one_or_none()
        if row is None:
            raise _not_signed_in()
        yield RequestContext(
            db=db,
            user_id=claims.user_id,
            user_name=row.full_name,
            tenant_id=claims.tenant_id,
            role=row.key,
            permissions=frozenset(row.permissions),
            ip=client_ip(request),
        )


CurrentContext = Annotated[RequestContext, Depends(get_context)]


def require(permission: str) -> Callable[[RequestContext], RequestContext]:
    def check(ctx: CurrentContext) -> RequestContext:
        if permission not in ctx.permissions:
            raise ApiError(403, "forbidden", "Your role doesn't allow this action.")
        return ctx

    check.required_permission = permission  # lets a test check every route has one
    return check
