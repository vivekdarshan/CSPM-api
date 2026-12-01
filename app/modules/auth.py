"""Sign-up, sign-in and sessions.

The browser keeps a short-lived access token in memory. The refresh token is in
an HttpOnly, SameSite=Strict cookie that scripts can't read and other sites
can't send. It is replaced on every use.
"""

from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Cookie, Request, Response
from pydantic import EmailStr, Field, StringConstraints
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app.config import get_settings
from app.core.audit import write_audit
from app.core.context import CurrentContext, client_ip
from app.core.db import api_engine, new_session, tenant_transaction
from app.core.errors import ApiError
from app.core.schemas import ApiInput, ApiModel, RoleKey
from app.core.security import (
    create_access_token,
    hash_password,
    hash_token,
    new_token,
    verify_password,
)
from app.models import Role, Tenant, TenantMember, User

router = APIRouter(prefix="/auth", tags=["Authentication"])

REFRESH_COOKIE = "cspm_refresh"
COOKIE_PATH = "/api/v1/auth"
ROTATION_GRACE = timedelta(seconds=20)
MAX_FAILURES_PER_EMAIL = 10
MAX_FAILURES_PER_IP = 50

# The upper limit stops huge passwords being used to exhaust the server
NewPassword = Annotated[str, Field(min_length=12, max_length=128)]
AnyPassword = Annotated[str, Field(min_length=1, max_length=128)]
PersonName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
OrgName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=100)]
Token = Annotated[str, Field(min_length=20, max_length=200)]
RefreshCookie = Annotated[str | None, Cookie(alias=REFRESH_COOKIE, include_in_schema=False)]


class RegisterInput(ApiInput):
    email: EmailStr
    full_name: PersonName
    organization: OrgName
    password: NewPassword


class LoginInput(ApiInput):
    email: EmailStr
    password: AnyPassword


class SwitchTenantInput(ApiInput):
    tenant_id: UUID


class InvitationLookup(ApiInput):
    token: Token


class InvitationInfo(ApiModel):
    email: str
    organization: str


class AcceptInvitationInput(ApiInput):
    token: Token
    # New users choose a name and password. Existing users enter their current one.
    full_name: PersonName | None = None
    password: AnyPassword


class Membership(ApiModel):
    tenant_id: UUID
    organization: str
    role: RoleKey


class CurrentUser(ApiModel):
    id: UUID
    name: str
    email: str
    tenant_id: UUID
    organization: str
    role: RoleKey
    permissions: list[str]
    memberships: list[Membership]


class SessionOut(ApiModel):
    access_token: str
    # Seconds, so a wrong clock on the user's device doesn't matter
    expires_in: int
    user: CurrentUser


def _load_user(user_id: UUID, tenant_id: UUID) -> CurrentUser:
    with new_session(api_engine(), tenant_id, user_id) as db:
        user = db.execute(select(User.full_name, User.email).where(User.id == user_id)).one()
        rows = db.execute(
            select(Tenant.id, Tenant.name, Role.key, Role.permissions)
            .join(TenantMember, TenantMember.tenant_id == Tenant.id)
            .join(Role, Role.key == TenantMember.role_key)
            .where(TenantMember.user_id == user_id)
            .order_by(Tenant.name)
        ).all()
    current = next(r for r in rows if r.id == tenant_id)
    return CurrentUser(
        id=user_id,
        name=user.full_name,
        email=user.email,
        tenant_id=tenant_id,
        organization=current.name,
        role=current.key,
        permissions=sorted(current.permissions),
        memberships=[Membership(tenant_id=r.id, organization=r.name, role=r.key) for r in rows],
    )


def _set_cookie(response: Response, token: str, max_age: int) -> None:
    response.set_cookie(
        REFRESH_COOKIE,
        token,
        max_age=max_age,
        path=COOKIE_PATH,
        httponly=True,
        secure=get_settings().is_production,
        samesite="strict",
    )


def _session(user_id: UUID, tenant_id: UUID) -> SessionOut:
    return SessionOut(
        access_token=create_access_token(user_id, tenant_id),
        expires_in=get_settings().access_token_minutes * 60,
        user=_load_user(user_id, tenant_id),
    )


def _start_session(
    request: Request, response: Response, user_id: UUID, tenant_id: UUID, name: str, action: str
) -> SessionOut:
    ttl = timedelta(days=get_settings().session_days)
    token, token_hash = new_token()
    with tenant_transaction(api_engine(), tenant_id, user_id) as db:
        db.execute(
            text("SELECT cspm.auth_create_session(:user, :tenant, :hash, :ttl)"),
            {"user": user_id, "tenant": tenant_id, "hash": token_hash, "ttl": ttl},
        )
        write_audit(db, tenant_id, action, actor_id=user_id, actor_name=name, ip=client_ip(request))
    _set_cookie(response, token, int(ttl.total_seconds()))
    return _session(user_id, tenant_id)


def _check_password(request: Request, email: str, password: str):
    """Returns the user, or raises. Slows down password guessing."""
    ip = client_ip(request)
    with tenant_transaction(api_engine(), None) as db:
        failures = db.execute(
            text("SELECT * FROM cspm.auth_recent_failures(:email, :ip)"),
            {"email": email, "ip": ip},
        ).one()
        user = db.execute(
            text("SELECT * FROM cspm.auth_find_user(:email)"), {"email": email}
        ).one_or_none()
    if failures.by_email >= MAX_FAILURES_PER_EMAIL or failures.by_ip >= MAX_FAILURES_PER_IP:
        raise ApiError(
            429,
            "too_many_attempts",
            "Too many failed attempts. Try again in 15 minutes.",
            {"Retry-After": "900"},
        )
    # No transaction is open while the deliberately slow hash runs
    ok = verify_password(password, user.password_hash if user else None)
    ok = ok and user is not None and user.is_active
    with tenant_transaction(api_engine(), None) as db:
        db.execute(
            text("SELECT cspm.auth_record_attempt(:email, :ip, :ok)"),
            {"email": email, "ip": ip, "ok": ok},
        )
    if not ok:
        raise ApiError(401, "invalid_credentials", "The email or password is incorrect.")
    return user


@router.post("/register", status_code=201)
def register(body: RegisterInput, request: Request, response: Response) -> SessionOut:
    """Create a user and a new organisation that they own."""
    password_hash = hash_password(body.password)
    try:
        with tenant_transaction(api_engine(), None) as db:
            created = db.execute(
                text("SELECT * FROM cspm.auth_register(:email, :name, :hash, :org)"),
                {
                    "email": body.email,
                    "name": body.full_name,
                    "hash": password_hash,
                    "org": body.organization,
                },
            ).one()
    except IntegrityError as e:
        raise ApiError(409, "email_taken", "An account with this email already exists.") from e
    return _start_session(
        request,
        response,
        created.user_id,
        created.tenant_id,
        body.full_name,
        "organization.created",
    )


@router.post("/login")
def login(body: LoginInput, request: Request, response: Response) -> SessionOut:
    user = _check_password(request, body.email, body.password)
    with new_session(api_engine(), None, user.user_id) as db:
        tenant_id = db.scalar(
            select(TenantMember.tenant_id)
            .where(TenantMember.user_id == user.user_id)
            .order_by(TenantMember.created_at, TenantMember.id)
            .limit(1)
        )
    if tenant_id is None:
        raise ApiError(403, "no_organization", "Your account doesn't belong to an organisation.")
    return _start_session(
        request, response, user.user_id, tenant_id, user.full_name, "auth.signed_in"
    )


@router.post("/refresh")
def refresh(response: Response, cookie: RefreshCookie = None) -> SessionOut:
    """Swap the refresh cookie for a new one and a fresh access token."""
    row = None
    if cookie:
        token, token_hash = new_token()
        # Commits even when refused, so a stolen token's session stays ended
        with tenant_transaction(api_engine(), None) as db:
            row = db.execute(
                text("SELECT * FROM cspm.auth_rotate_session(:old, :new, :grace)"),
                {"old": hash_token(cookie), "new": token_hash, "grace": ROTATION_GRACE},
            ).one_or_none()
    if row is None:
        raise ApiError(401, "session_expired", "Your session has ended. Sign in again.")
    _set_cookie(response, token, int((row.expires_at - datetime.now(UTC)).total_seconds()))
    return _session(row.user_id, row.tenant_id)


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, cookie: RefreshCookie = None) -> None:
    if cookie:
        with tenant_transaction(api_engine(), None) as db:
            row = db.execute(
                text("SELECT * FROM cspm.auth_revoke_session(:hash)"),
                {"hash": hash_token(cookie)},
            ).one_or_none()
        if row:
            with tenant_transaction(api_engine(), row.tenant_id, row.user_id) as db:
                name = db.scalar(select(User.full_name).where(User.id == row.user_id))
                write_audit(
                    db,
                    row.tenant_id,
                    "auth.signed_out",
                    actor_id=row.user_id,
                    actor_name=name or "Unknown user",
                    ip=client_ip(request),
                )
    response.delete_cookie(
        REFRESH_COOKIE,
        path=COOKIE_PATH,
        httponly=True,
        secure=get_settings().is_production,
        samesite="strict",
    )


@router.get("/me")
def me(ctx: CurrentContext) -> CurrentUser:
    return _load_user(ctx.user_id, ctx.tenant_id)


@router.post("/switch-organization")
def switch_organization(
    body: SwitchTenantInput,
    ctx: CurrentContext,
    request: Request,
    response: Response,
    cookie: RefreshCookie = None,
) -> SessionOut:
    """Start a session in another organisation you belong to."""
    member = ctx.db.scalar(
        select(TenantMember.id).where(
            TenantMember.user_id == ctx.user_id, TenantMember.tenant_id == body.tenant_id
        )
    )
    ctx.db.rollback()
    if member is None:
        raise ApiError(404, "not_found", "Organisation not found.")
    if cookie:
        with tenant_transaction(api_engine(), None) as db:
            db.execute(
                text("SELECT * FROM cspm.auth_revoke_session(:hash)"), {"hash": hash_token(cookie)}
            )
    return _start_session(
        request, response, ctx.user_id, body.tenant_id, ctx.user_name, "auth.signed_in"
    )


def _find_invitation(token: str):
    with tenant_transaction(api_engine(), None) as db:
        row = db.execute(
            text("SELECT * FROM cspm.auth_find_invitation(:hash)"), {"hash": hash_token(token)}
        ).one_or_none()
    if row is None:
        raise ApiError(404, "invitation_invalid", "This invitation is not valid or has expired.")
    return row


# POST, so the token stays out of URLs and access logs
@router.post("/invitations/lookup")
def look_up_invitation(body: InvitationLookup) -> InvitationInfo:
    row = _find_invitation(body.token)
    return InvitationInfo(email=row.email, organization=row.tenant_name)


@router.post("/invitations/accept")
def accept_invitation(
    body: AcceptInvitationInput, request: Request, response: Response
) -> SessionOut:
    invitation = _find_invitation(body.token)
    with tenant_transaction(api_engine(), None) as db:
        exists = db.execute(
            text("SELECT 1 FROM cspm.auth_find_user(:email)"), {"email": invitation.email}
        ).one_or_none()
    if exists:
        user = _check_password(request, invitation.email, body.password)
        name, password_hash = user.full_name, None
    else:
        if not body.full_name:
            raise ApiError(422, "name_required", "Enter your name.")
        if len(body.password) < 12:
            raise ApiError(422, "weak_password", "Use a password of at least 12 characters.")
        name, password_hash = body.full_name, hash_password(body.password)
    with tenant_transaction(api_engine(), None) as db:
        joined = db.execute(
            text("SELECT * FROM cspm.auth_accept_invitation(:token, :name, :hash)"),
            {"token": hash_token(body.token), "name": name, "hash": password_hash},
        ).one_or_none()
    if joined is None:
        raise ApiError(404, "invitation_invalid", "This invitation is not valid or has expired.")
    return _start_session(
        request, response, joined.user_id, joined.tenant_id, name, "member.joined"
    )
