"""Connecting AWS accounts, testing them and starting scans."""

import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from pydantic import Field, StringConstraints, model_validator
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as upsert
from sqlalchemy.exc import IntegrityError

from app.aws.connection import ConnectionTest, check_connection
from app.aws.permissions import PERMISSIONS_POLICY, ROLE_NAME, cloudformation_template
from app.aws.sessions import ROLE_ARN, PlatformAwsError
from app.config import get_settings
from app.core.audit import audit
from app.core.context import RequestContext, require
from app.core.errors import ApiError, not_found
from app.core.posture import OPEN_STATUSES
from app.core.schemas import (
    AccountEnvironment,
    ApiInput,
    ApiModel,
    CloudProvider,
    Page,
    PageParams,
)
from app.models import Alert, Asset, AwsConnectionSetup, CloudAccount, Finding, ScanRun
from app.scanning.progress import percent

router = APIRouter(tags=["Cloud accounts"])

SETUP_HOURS = 24
TEMPLATE_PATH = "/cloud-accounts/aws/template"

CanRead = Annotated[RequestContext, Depends(require("accounts:read"))]
CanManage = Annotated[RequestContext, Depends(require("accounts:manage"))]
CanScan = Annotated[RequestContext, Depends(require("scans:run"))]

AccountName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=40)]
Region = Annotated[str, Field(pattern=r"^[a-z]{2}(-[a-z]+)+-\d$")]


class ConnectionCheck(ApiModel):
    id: str
    label: str
    status: Literal["pass", "fail", "warn", "skipped"]
    detail: str


class AwsConnection(ApiModel):
    role_arn: str
    trust_external_id: str
    last_checked_at: datetime
    checks: list[ConnectionCheck]


class CloudAccountOut(ApiModel):
    id: UUID
    provider: CloudProvider
    name: str
    external_id: str = Field(description="AWS account ID")
    environment: AccountEnvironment
    scan_all_regions: bool
    regions: list[str]
    status: Literal["connected", "pending", "error", "disconnected"]
    status_message: str | None
    connected_at: datetime
    last_scan_at: datetime | None
    last_discovery_at: datetime | None = Field(
        description="Last time every service and region was listed successfully"
    )
    asset_count: int
    open_finding_count: int
    connection: AwsConnection


class AwsOnboardingSetup(ApiModel):
    setup_id: UUID
    principal_account_id: str
    trust_external_id: str
    role_name: str
    template_path: str
    permissions_policy: str = Field(description="IAM policy for setting the role up by hand")
    expires_at: datetime


class RegionsInput(ApiInput):
    scan_all_regions: bool = True
    regions: list[Region] = Field(default=[], max_length=50)

    @model_validator(mode="after")
    def check_regions(self):
        if not self.scan_all_regions and not self.regions:
            raise ValueError("Select at least one region.")
        self.regions = list(dict.fromkeys(self.regions))
        return self


class ConnectAwsAccountInput(RegionsInput):
    setup_id: UUID
    name: AccountName
    account_id: Annotated[str, Field(pattern=r"^\d{12}$")]
    environment: AccountEnvironment
    role_arn: Annotated[str, Field(max_length=600)]


class UpdateAccountInput(RegionsInput):
    name: AccountName
    environment: AccountEnvironment


class ConnectionTestResult(ApiModel):
    ok: bool
    checked_at: datetime
    checks: list[ConnectionCheck]


class ConnectAwsAccountResult(ConnectionTestResult):
    # Set only when the test passed and the account was saved
    account: CloudAccountOut | None = None


class ScanProgress(ApiModel):
    """Estimated from finished steps, not from time. Counts are null until known."""

    phase: Literal["queued", "connecting", "discovering", "evaluating", "saving", "finished"]
    percent: int = Field(ge=0, le=100)
    scopes_done: int | None = Field(description="Service and region lists read")
    scopes_total: int | None
    resources_discovered: int | None
    checks_evaluated: int | None
    checks_total: int | None
    findings_detected: int | None = Field(description="Checks that failed in this scan")
    updated_at: datetime | None
    stalled: bool = Field(
        description="The worker stopped reporting. Another one resumes it when its lease ends."
    )


class ScanRunOut(ApiModel):
    id: UUID
    account_id: UUID
    trigger: Literal["scheduled", "manual"]
    status: Literal["queued", "running", "succeeded", "partial", "failed"]
    started_at: datetime = Field(description="When it was queued, until a worker starts it")
    finished_at: datetime | None
    assets_scanned: int | None
    findings_found: int | None
    error: str | None
    progress: ScanProgress


def _accounts_query():
    assets = (
        select(func.count())
        .select_from(Asset)
        .where(Asset.cloud_account_id == CloudAccount.id, Asset.lifecycle == "active")
        .correlate(CloudAccount)
        .scalar_subquery()
    )
    findings = (
        select(func.count())
        .select_from(Finding)
        .where(Finding.cloud_account_id == CloudAccount.id, Finding.status.in_(OPEN_STATUSES))
        .correlate(CloudAccount)
        .scalar_subquery()
    )
    return select(CloudAccount, assets, findings)


def _account_out(account: CloudAccount, assets: int, findings: int) -> CloudAccountOut:
    return CloudAccountOut(
        id=account.id,
        provider=account.provider,
        name=account.name,
        external_id=account.provider_account_id,
        environment=account.environment,
        scan_all_regions=account.scan_all_regions,
        regions=account.regions,
        status=account.status,
        status_message=account.status_message,
        connected_at=account.connected_at,
        last_scan_at=account.last_scan_at,
        last_discovery_at=account.last_discovery_at,
        asset_count=assets,
        open_finding_count=findings,
        connection=AwsConnection(
            role_arn=account.role_arn,
            trust_external_id=account.trust_external_id,
            last_checked_at=account.connection_checked_at,
            checks=[ConnectionCheck(**c) for c in account.connection_checks],
        ),
    )


def _load_account(ctx: RequestContext, account_id: UUID) -> CloudAccountOut:
    row = ctx.db.execute(_accounts_query().where(CloudAccount.id == account_id)).one_or_none()
    if row is None:
        raise not_found("Account")
    return _account_out(*row)


def _progress(run: ScanRun) -> ScanProgress:
    state = dict(run.progress or {})
    finished = run.status not in ("queued", "running")
    if run.status == "queued":
        state = {"phase": "queued"}
    elif finished:
        state["phase"] = "finished"
        if run.assets_scanned is not None:
            state["resources"] = run.assets_scanned
    stalled = (
        run.status == "running"
        and run.lease_expires_at is not None
        and run.lease_expires_at < datetime.now(UTC)
    )
    return ScanProgress(
        phase=state.get("phase", "connecting"),
        percent=100 if finished else percent(state),
        scopes_done=state.get("scopesDone"),
        scopes_total=state.get("scopesTotal"),
        resources_discovered=state.get("resources"),
        checks_evaluated=state.get("checksDone"),
        checks_total=state.get("checksTotal"),
        findings_detected=state.get("findings"),
        updated_at=run.progress_updated_at,
        stalled=stalled,
    )


def _scan_out(run: ScanRun) -> ScanRunOut:
    return ScanRunOut(
        id=run.id,
        account_id=run.cloud_account_id,
        trigger=run.trigger,
        status=run.status,
        started_at=run.started_at or run.queued_at,
        finished_at=run.finished_at,
        assets_scanned=run.assets_scanned,
        findings_found=run.findings_found,
        error=run.error,
        progress=_progress(run),
    )


def _require_platform_account() -> str:
    account_id = get_settings().aws_principal_account_id
    if not account_id:
        raise ApiError(
            503,
            "aws_not_configured",
            "Connecting AWS accounts isn't set up on this server. Set AWS_PRINCIPAL_ACCOUNT_ID.",
        )
    return account_id


def _run_check(
    ctx: RequestContext,
    account_id: str,
    role_arn: str,
    external_id: str,
    selected: list[str] | None,
) -> ConnectionTest:
    # Don't hold a database transaction open while waiting for AWS
    ctx.db.rollback()
    try:
        return check_connection(account_id, role_arn, external_id, selected)
    except PlatformAwsError as e:
        audit(ctx, "aws.platform_credentials_failed", "aws_account", account_id)
        ctx.db.commit()
        raise ApiError(
            503,
            "aws_unavailable",
            "We couldn't sign in to AWS. This is a problem on our side, not with your role.",
        ) from e


@router.get("/cloud-accounts")
def list_accounts(ctx: CanRead, page: Annotated[PageParams, Depends()]) -> Page[CloudAccountOut]:
    total = ctx.db.scalar(select(func.count()).select_from(CloudAccount))
    rows = ctx.db.execute(
        _accounts_query()
        .order_by(CloudAccount.name, CloudAccount.id)
        .limit(page.limit)
        .offset(page.offset)
    )
    return Page(
        items=[_account_out(*r) for r in rows], total=total, limit=page.limit, offset=page.offset
    )


# Not secret: it holds no customer values, and a download link can't send a token
@router.get(TEMPLATE_PATH, response_class=Response)
def download_template() -> Response:
    """CloudFormation template for the read-only role."""
    return Response(
        cloudformation_template(),
        media_type="application/yaml",
        headers={"Content-Disposition": 'attachment; filename="vigil-read-only-role.yaml"'},
    )


@router.post("/cloud-accounts/aws/setup", status_code=201)
def create_setup(ctx: CanManage) -> AwsOnboardingSetup:
    """Issue a new external ID. It works for one connection, within 24 hours."""
    principal = _require_platform_account()
    setup = AwsConnectionSetup(
        tenant_id=ctx.tenant_id,
        external_id=f"vigil-{secrets.token_hex(16)}",
        created_by=ctx.user_id,
        expires_at=datetime.now(UTC) + timedelta(hours=SETUP_HOURS),
    )
    ctx.db.add(setup)
    ctx.db.flush()
    audit(ctx, "cloud_account.setup_started", "aws_connection_setup", setup.id)
    ctx.db.commit()
    return AwsOnboardingSetup(
        setup_id=setup.id,
        principal_account_id=principal,
        trust_external_id=setup.external_id,
        role_name=ROLE_NAME,
        template_path=f"{get_settings().public_api_url.rstrip('/')}/api/v1{TEMPLATE_PATH}",
        permissions_policy=PERMISSIONS_POLICY,
        expires_at=setup.expires_at,
    )


@router.post("/cloud-accounts/aws")
def connect_aws(body: ConnectAwsAccountInput, ctx: CanManage) -> ConnectAwsAccountResult:
    """Test the role. If every check passes, save the account as connected."""
    _require_platform_account()
    match = ROLE_ARN.match(body.role_arn.strip())
    if not match:
        raise ApiError(
            422, "invalid_role_arn", "Enter a valid role ARN from a standard AWS region."
        )
    role_arn = match.group(0)
    if match.group(1) != body.account_id:
        raise ApiError(422, "account_mismatch", "The role belongs to a different AWS account.")

    # The external ID is looked up, never taken from the request. A caller
    # can't make us use one that was issued to someone else.
    setup = ctx.db.get(AwsConnectionSetup, body.setup_id)
    if setup is None or setup.used_at or setup.expires_at <= datetime.now(UTC):
        raise ApiError(
            409,
            "setup_expired",
            "This setup has expired or was already used. Start again to get a new external ID.",
        )
    external_id = setup.external_id
    already = ctx.db.scalar(
        select(CloudAccount.name).where(CloudAccount.provider_account_id == body.account_id)
    )
    if already:
        raise ApiError(
            409, "already_connected", f'This AWS account is already connected as "{already}".'
        )

    test = _run_check(
        ctx,
        body.account_id,
        role_arn,
        external_id,
        None if body.scan_all_regions else body.regions,
    )
    now = datetime.now(UTC)
    audit(
        ctx,
        "cloud_account.connection_tested",
        "aws_account",
        body.account_id,
        ok=test.ok,
        roleArn=role_arn,
        failure=test.failure,
    )
    if not test.ok:
        ctx.db.commit()
        return ConnectAwsAccountResult(ok=False, checked_at=now, checks=test.checks)

    claimed = ctx.db.execute(
        update(AwsConnectionSetup)
        .where(AwsConnectionSetup.id == body.setup_id, AwsConnectionSetup.used_at.is_(None))
        .values(used_at=now)
        .execution_options(synchronize_session=False)
    )
    if claimed.rowcount != 1:
        raise ApiError(409, "setup_expired", "This setup was already used. Start again.")
    account = CloudAccount(
        tenant_id=ctx.tenant_id,
        provider="aws",
        name=body.name,
        provider_account_id=body.account_id,
        environment=body.environment,
        scan_all_regions=body.scan_all_regions,
        # What the person chose, even if some aren't enabled yet
        regions=test.regions if body.scan_all_regions else body.regions,
        status="connected",
        role_arn=role_arn,
        trust_external_id=external_id,
        connection_checks=test.checks,
        connection_checked_at=now,
    )
    ctx.db.add(account)
    try:
        ctx.db.flush()
    except IntegrityError as e:
        raise ApiError(409, "already_connected", "This AWS account is already connected.") from e
    audit(
        ctx,
        "cloud_account.connected",
        "cloud_account",
        account.id,
        awsAccountId=body.account_id,
        roleArn=role_arn,
    )
    ctx.db.commit()
    return ConnectAwsAccountResult(
        ok=True, checked_at=now, checks=test.checks, account=_load_account(ctx, account.id)
    )


@router.get("/cloud-accounts/{account_id}")
def get_account(account_id: UUID, ctx: CanRead) -> CloudAccountOut:
    return _load_account(ctx, account_id)


@router.patch("/cloud-accounts/{account_id}")
def update_account(account_id: UUID, body: UpdateAccountInput, ctx: CanManage) -> CloudAccountOut:
    account = ctx.db.scalar(
        select(CloudAccount).where(CloudAccount.id == account_id).with_for_update()
    )
    if account is None:
        raise not_found("Account")
    changes: dict[str, Any] = body.model_dump()
    if body.scan_all_regions:
        changes.pop("regions")  # the next scan fills these in
    before = {k: getattr(account, k) for k in changes}
    for name, value in changes.items():
        setattr(account, name, value)
    audit(ctx, "cloud_account.updated", "cloud_account", account_id, before=before, after=changes)
    ctx.db.commit()
    return _load_account(ctx, account_id)


@router.delete("/cloud-accounts/{account_id}", status_code=204)
def disconnect_account(account_id: UUID, ctx: CanManage) -> None:
    """Delete the account with its assets, findings and scans. Audit entries stay."""
    account = ctx.db.get(CloudAccount, account_id)
    if account is None:
        raise not_found("Account")
    audit(
        ctx,
        "cloud_account.disconnected",
        "cloud_account",
        account_id,
        name=account.name,
        awsAccountId=account.provider_account_id,
    )
    ctx.db.delete(account)
    ctx.db.commit()


@router.post("/cloud-accounts/{account_id}/test-connection")
def test_connection(account_id: UUID, ctx: CanManage) -> ConnectionTestResult:
    account = ctx.db.get(CloudAccount, account_id)
    if account is None:
        raise not_found("Account")
    test = _run_check(
        ctx,
        account.provider_account_id,
        account.role_arn,
        account.trust_external_id,
        None if account.scan_all_regions else list(account.regions),
    )
    now = datetime.now(UTC)
    # Read again: it may have been disconnected while we waited for AWS
    account = ctx.db.scalar(
        select(CloudAccount)
        .where(CloudAccount.id == account_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if account is None:
        raise not_found("Account")
    if not test.ok and account.status != "error":
        ctx.db.add(
            Alert(
                tenant_id=ctx.tenant_id,
                cloud_account_id=account_id,
                type="connection_failed",
                title=f"Connection lost: {account.name}",
                message=test.failure or "The connection test failed.",
            )
        )
    account.status = "connected" if test.ok else "error"
    account.status_message = test.failure
    account.connection_checks = test.checks
    account.connection_checked_at = now
    audit(
        ctx,
        "cloud_account.connection_tested",
        "cloud_account",
        account_id,
        ok=test.ok,
        roleArn=account.role_arn,
        failure=test.failure,
    )
    ctx.db.commit()
    return ConnectionTestResult(ok=test.ok, checked_at=now, checks=test.checks)


def _queue_scan(ctx: RequestContext, account_id: UUID) -> ScanRun:
    """Queue a scan, or return the one already in progress."""
    for _ in range(3):
        new_id = ctx.db.scalar(
            upsert(ScanRun)
            .values(
                tenant_id=ctx.tenant_id,
                cloud_account_id=account_id,
                trigger="manual",
                requested_by=ctx.user_id,
            )
            .on_conflict_do_nothing()
            .returning(ScanRun.id)
        )
        if new_id:
            audit(ctx, "scan.requested", "cloud_account", account_id, scanId=str(new_id))
            return ctx.db.get_one(ScanRun, new_id)
        active = ctx.db.scalar(
            select(ScanRun).where(
                ScanRun.cloud_account_id == account_id,
                ScanRun.status.in_(("queued", "running")),
            )
        )
        if active:
            return active
        # It finished between the two queries, so try again
    raise ApiError(409, "scan_conflict", "Couldn't start the scan. Try again.")


@router.get("/cloud-accounts/{account_id}/scans")
def list_account_scans(
    account_id: UUID, ctx: CanRead, page: Annotated[PageParams, Depends()]
) -> Page[ScanRunOut]:
    if ctx.db.get(CloudAccount, account_id) is None:
        raise not_found("Account")
    where = ScanRun.cloud_account_id == account_id
    total = ctx.db.scalar(select(func.count()).select_from(ScanRun).where(where))
    rows = ctx.db.scalars(
        select(ScanRun)
        .where(where)
        .order_by(ScanRun.queued_at.desc(), ScanRun.id)
        .limit(page.limit)
        .offset(page.offset)
    )
    return Page(
        items=[_scan_out(r) for r in rows], total=total, limit=page.limit, offset=page.offset
    )


@router.post("/cloud-accounts/{account_id}/scans", status_code=202)
def start_account_scan(account_id: UUID, ctx: CanScan) -> ScanRunOut:
    """Queue a scan. A background worker runs it."""
    account = ctx.db.get(CloudAccount, account_id)
    if account is None:
        raise not_found("Account")
    if account.status != "connected":
        raise ApiError(409, "not_connected", "Fix the account's connection before scanning it.")
    run = _queue_scan(ctx, account_id)
    ctx.db.commit()
    return _scan_out(run)


@router.get("/scans")
def list_scans(
    ctx: CanRead,
    page: Annotated[PageParams, Depends()],
    active: Annotated[bool, Query(description="Only queued and running scans")] = False,
) -> Page[ScanRunOut]:
    """Scans across every account, newest first. Poll this for progress."""
    query = select(ScanRun)
    if active:
        query = query.where(ScanRun.status.in_(("queued", "running")))
    total = ctx.db.scalar(select(func.count()).select_from(query.subquery()))
    rows = ctx.db.scalars(
        query.order_by(ScanRun.queued_at.desc(), ScanRun.id).limit(page.limit).offset(page.offset)
    )
    return Page(
        items=[_scan_out(r) for r in rows], total=total, limit=page.limit, offset=page.offset
    )


@router.get("/scans/{scan_id}")
def get_scan(scan_id: UUID, ctx: CanRead) -> ScanRunOut:
    """The job-status API: a scan's state and live progress."""
    run = ctx.db.get(ScanRun, scan_id)
    if run is None:
        raise not_found("Scan")
    return _scan_out(run)


@router.post("/scans", status_code=202)
def start_all_scans(ctx: CanScan) -> list[ScanRunOut]:
    """Queue a scan of every connected account."""
    ids = ctx.db.scalars(
        select(CloudAccount.id).where(CloudAccount.status == "connected").order_by(CloudAccount.id)
    ).all()
    runs = [_queue_scan(ctx, account_id) for account_id in ids]
    ctx.db.commit()
    return [_scan_out(r) for r in runs]
