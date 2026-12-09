"""Dashboard, assets, findings, compliance, alerts and remediations."""

import json
from datetime import UTC, date, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import Field, StringConstraints, model_validator
from sqlalchemy import Select, and_, func, select
from sqlalchemy.dialects.postgresql import insert as upsert

from app.core.audit import audit
from app.core.context import RequestContext, require
from app.core.errors import ApiError, not_found
from app.core.posture import OPEN_STATUSES, open_counts, score
from app.core.schemas import (
    ApiInput,
    ApiModel,
    CloudProvider,
    Exposure,
    Page,
    PageParams,
    Severity,
    SeverityCounts,
)
from app.models import (
    Alert,
    AlertRead,
    Asset,
    CheckResult,
    CloudAccount,
    DiscoveryScope,
    Finding,
    FindingEvent,
    PostureSnapshot,
    Remediation,
    Tenant,
)
from app.scanning.rules import RULE_DEPENDENCIES, RULES, RULES_BY_ID

router = APIRouter()

Paging = Annotated[PageParams, Depends()]
FindingStatus = Literal["open", "in_progress", "resolved", "suppressed"]
SuppressionReason = Literal["intentional", "accepted_risk", "false_positive"]

PUBLIC = ("confirmed", "likely")
TREND_DAYS = 30


def _count(ctx: RequestContext, query: Select) -> int:
    return ctx.db.scalar(select(func.count()).select_from(query.order_by(None).subquery())) or 0


# ---------------------------------------------------------------- dashboard


class DashboardSummary(ApiModel):
    score: int | None = Field(description="0-100. Null until the first scan finishes.")
    score_delta: int = Field(description="Change over up to 30 days")
    open_findings: SeverityCounts
    total_assets: int
    exposed_assets: int
    connected_accounts: int
    total_accounts: int
    last_scan_at: datetime | None


class TrendPoint(ApiModel):
    date: date
    critical: int
    high: int
    medium: int
    low: int


@router.get("/dashboard/summary", tags=["Dashboard"])
def dashboard_summary(
    ctx: Annotated[RequestContext, Depends(require("dashboard:read"))],
) -> DashboardSummary:
    total, connected, last_scan = ctx.db.execute(
        select(
            func.count(),
            func.count().filter(CloudAccount.status == "connected"),
            func.max(CloudAccount.last_scan_at),
        ).select_from(CloudAccount)
    ).one()
    assets, exposed = ctx.db.execute(
        select(func.count(), func.count().filter(Asset.exposure.in_(PUBLIC)))
        .select_from(Asset)
        .where(Asset.lifecycle == "active")
    ).one()
    counts = open_counts(ctx.db)
    # With nothing scanned, 100 would look like a clean bill of health
    current = score(counts) if last_scan else None
    earlier = ctx.db.scalar(
        select(PostureSnapshot.score)
        .where(PostureSnapshot.day >= datetime.now(UTC).date() - timedelta(days=TREND_DAYS))
        .order_by(PostureSnapshot.day)
        .limit(1)
    )
    return DashboardSummary(
        score=current,
        score_delta=0 if current is None or earlier is None else current - earlier,
        open_findings=counts,
        total_assets=assets,
        exposed_assets=exposed,
        connected_accounts=connected,
        total_accounts=total,
        last_scan_at=last_scan,
    )


@router.get("/dashboard/trend", tags=["Dashboard"])
def dashboard_trend(
    ctx: Annotated[RequestContext, Depends(require("dashboard:read"))],
) -> list[TrendPoint]:
    """Open findings per day, starting from the first scan. Up to 30 days."""
    today = datetime.now(UTC).date()
    start = today - timedelta(days=TREND_DAYS - 1)
    snapshots = {
        s.day: s
        for s in ctx.db.scalars(select(PostureSnapshot).where(PostureSnapshot.day >= start))
    }
    # Counts as they were when the chart starts
    latest = ctx.db.scalar(
        select(PostureSnapshot)
        .where(PostureSnapshot.day < start)
        .order_by(PostureSnapshot.day.desc())
        .limit(1)
    )
    points = []
    for offset in range(TREND_DAYS):
        day = start + timedelta(days=offset)
        latest = snapshots.get(day, latest)
        if latest is None:
            continue  # don't draw zeros for days before the first scan
        values = open_counts(ctx.db) if day == today else latest
        points.append(
            TrendPoint(
                date=day,
                critical=values.critical,
                high=values.high,
                medium=values.medium,
                low=values.low,
            )
        )
    return points


# ---------------------------------------------------------------- assets


class AssetOut(ApiModel):
    id: UUID
    account_id: UUID
    provider: CloudProvider
    category: Literal["compute", "storage", "database", "identity", "network", "logging"]
    resource_type: str
    name: str
    resource_id: str
    region: str
    tags: dict[str, str]
    publicly_exposed: bool = Field(description="True when exposure is confirmed or likely")
    exposure: Exposure
    lifecycle: Literal["active", "deleted", "not_visible"]
    lifecycle_changed_at: datetime | None
    open_finding_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    configuration: dict[str, Any] = Field(description='Shape depends on "kind"')


def _assets_query() -> Select:
    findings = (
        select(func.count())
        .select_from(Finding)
        .where(Finding.asset_id == Asset.id, Finding.status.in_(OPEN_STATUSES))
        .correlate(Asset)
        .scalar_subquery()
    )
    return select(Asset, CloudAccount.provider, findings).join(
        CloudAccount, CloudAccount.id == Asset.cloud_account_id
    )


def _asset_out(asset: Asset, provider: str, findings: int) -> AssetOut:
    return AssetOut(
        id=asset.id,
        account_id=asset.cloud_account_id,
        provider=provider,
        category=asset.category,
        resource_type=asset.resource_type,
        name=asset.name,
        resource_id=asset.resource_id,
        region=asset.region,
        tags=asset.tags,
        publicly_exposed=asset.exposure in PUBLIC,
        exposure=asset.exposure,
        lifecycle=asset.lifecycle,
        lifecycle_changed_at=asset.lifecycle_changed_at,
        open_finding_count=findings,
        first_seen_at=asset.first_seen_at,
        last_seen_at=asset.last_seen_at,
        configuration=asset.configuration,
    )


@router.get("/assets", tags=["Assets"])
def list_assets(
    ctx: Annotated[RequestContext, Depends(require("assets:read"))],
    page: Paging,
    account_id: Annotated[UUID | None, Query(alias="accountId")] = None,
    resource_type: Annotated[str | None, Query(alias="resourceType", max_length=100)] = None,
    region: Annotated[str | None, Query(max_length=50)] = None,
    lifecycle: Literal["active", "deleted", "not_visible", "all"] = "active",
) -> Page[AssetOut]:
    query = _assets_query()
    if account_id:
        query = query.where(Asset.cloud_account_id == account_id)
    if resource_type:
        query = query.where(Asset.resource_type == resource_type)
    if region:
        query = query.where(Asset.region == region)
    if lifecycle != "all":
        query = query.where(Asset.lifecycle == lifecycle)
    rows = ctx.db.execute(
        query.order_by(Asset.name, Asset.id).limit(page.limit).offset(page.offset)
    )
    return Page(
        items=[_asset_out(*r) for r in rows],
        total=_count(ctx, query.with_only_columns(Asset.id)),
        limit=page.limit,
        offset=page.offset,
    )


@router.get("/assets/{asset_id}", tags=["Assets"])
def get_asset(
    asset_id: UUID, ctx: Annotated[RequestContext, Depends(require("assets:read"))]
) -> AssetOut:
    row = ctx.db.execute(_assets_query().where(Asset.id == asset_id)).one_or_none()
    if row is None:
        raise not_found("Asset")
    return _asset_out(*row)


# ---------------------------------------------------------------- findings


class RemediationGuidance(ApiModel):
    summary: str
    steps: list[str]
    automatable: bool = Field(description="Always false: the platform only has read access")
    effort: Literal["minutes", "hours", "days"] | None
    cli_command: str | None


class FindingRisk(ApiModel):
    why_it_matters: str
    attack_scenario: str
    impacts: list[
        Literal[
            "data_exposure",
            "account_takeover",
            "service_disruption",
            "data_loss",
            "lateral_movement",
            "audit_gap",
        ]
    ]
    exploitability: Literal["easy", "moderate", "hard"]


class FindingEventOut(ApiModel):
    at: datetime
    by: str
    # resolved_by_scan: the problem is gone. resource_removed: the resource is.
    type: Literal["detected", "status_changed", "resolved_by_scan", "resource_removed"]
    status: FindingStatus | None
    reason: SuppressionReason | None
    note: str | None


class FindingOut(ApiModel):
    id: UUID
    rule_id: str
    title: str
    description: str
    severity: Severity
    status: FindingStatus
    category: Literal["misconfiguration", "exposure", "identity", "encryption", "logging"]
    exposure: Exposure
    evidence: dict[str, Any] = Field(description="The settings this result is based on")
    provider: CloudProvider
    account_id: UUID
    asset_id: UUID
    resource_name: str
    resource_type: str
    region: str
    compliance_refs: list[str]
    first_seen_at: datetime
    last_seen_at: datetime
    remediation: RemediationGuidance
    risk: FindingRisk
    history: list[FindingEventOut] = Field(description="Oldest first")


class UpdateFindingStatusInput(ApiInput):
    status: Literal["open", "in_progress", "suppressed"]
    reason: SuppressionReason | None = None
    note: Annotated[str, StringConstraints(strip_whitespace=True, max_length=2000)] | None = None

    @model_validator(mode="after")
    def check_reason(self):
        if self.status == "suppressed" and self.reason is None:
            raise ValueError("Choose a reason for suppressing this finding.")
        if self.status != "suppressed":
            self.reason = None
        return self


def _findings_query() -> Select:
    return (
        select(Finding, Asset, CloudAccount.provider)
        .join(Asset, Asset.id == Finding.asset_id)
        .join(CloudAccount, CloudAccount.id == Finding.cloud_account_id)
    )


def _findings_out(ctx: RequestContext, rows: list) -> list[FindingOut]:
    history: dict[UUID, list[FindingEventOut]] = {}
    events = ctx.db.scalars(
        select(FindingEvent)
        .where(FindingEvent.finding_id.in_([f.id for f, _, _ in rows]))
        .order_by(FindingEvent.created_at, FindingEvent.id)
    )
    for e in events:
        history.setdefault(e.finding_id, []).append(
            FindingEventOut(
                at=e.created_at,
                by=e.actor_name,
                type=e.type,
                status=e.status,
                reason=e.reason,
                note=e.note,
            )
        )
    out = []
    for finding, asset, provider in rows:
        rule = RULES_BY_ID.get(finding.rule_id)
        out.append(
            FindingOut(
                id=finding.id,
                rule_id=finding.rule_id,
                title=finding.title,
                description=finding.description,
                severity=finding.severity,
                status=finding.status,
                category=finding.category,
                exposure=finding.exposure,
                evidence=finding.evidence,
                provider=provider,
                account_id=finding.cloud_account_id,
                asset_id=finding.asset_id,
                resource_name=asset.name,
                resource_type=asset.resource_type,
                region=asset.region,
                compliance_refs=finding.compliance_refs,
                first_seen_at=finding.first_seen_at,
                last_seen_at=finding.last_seen_at,
                remediation=RemediationGuidance(
                    summary=rule.fix_summary if rule else "This check has been retired.",
                    steps=list(rule.fix_steps) if rule else [],
                    automatable=False,
                    effort=rule.effort if rule else None,
                    cli_command=finding.cli_command,
                ),
                risk=FindingRisk(
                    why_it_matters=rule.why_it_matters if rule else "",
                    attack_scenario=rule.attack_scenario if rule else "",
                    impacts=list(rule.impacts) if rule else [],
                    exploitability=rule.exploitability if rule else "hard",
                ),
                history=history.get(finding.id, []),
            )
        )
    return out


@router.get("/findings", tags=["Findings"])
def list_findings(
    ctx: Annotated[RequestContext, Depends(require("findings:read"))],
    page: Paging,
    account_id: Annotated[UUID | None, Query(alias="accountId")] = None,
    asset_id: Annotated[UUID | None, Query(alias="assetId")] = None,
    severity: Severity | None = None,
    status: FindingStatus | None = None,
) -> Page[FindingOut]:
    query = _findings_query()
    if account_id:
        query = query.where(Finding.cloud_account_id == account_id)
    if asset_id:
        query = query.where(Finding.asset_id == asset_id)
    if severity:
        query = query.where(Finding.severity == severity)
    if status:
        query = query.where(Finding.status == status)
    rows = ctx.db.execute(
        query.order_by(Finding.first_seen_at.desc(), Finding.id)
        .limit(page.limit)
        .offset(page.offset)
    ).all()
    return Page(
        items=_findings_out(ctx, rows),
        total=_count(ctx, query.with_only_columns(Finding.id)),
        limit=page.limit,
        offset=page.offset,
    )


def _load_finding(ctx: RequestContext, finding_id: UUID) -> FindingOut:
    row = ctx.db.execute(_findings_query().where(Finding.id == finding_id)).one_or_none()
    if row is None:
        raise not_found("Finding")
    return _findings_out(ctx, [row])[0]


@router.get("/findings/{finding_id}", tags=["Findings"])
def get_finding(
    finding_id: UUID, ctx: Annotated[RequestContext, Depends(require("findings:read"))]
) -> FindingOut:
    return _load_finding(ctx, finding_id)


@router.patch("/findings/{finding_id}/status", tags=["Findings"])
def update_finding_status(
    finding_id: UUID,
    body: UpdateFindingStatusInput,
    ctx: Annotated[RequestContext, Depends(require("findings:manage"))],
) -> FindingOut:
    """Only a scan can resolve a finding, once it sees the problem is gone."""
    finding = ctx.db.scalar(select(Finding).where(Finding.id == finding_id).with_for_update())
    if finding is None:
        raise not_found("Finding")
    if finding.status == "resolved":
        raise ApiError(
            409,
            "already_resolved",
            "This finding is resolved. It reopens automatically if a scan sees it again.",
        )
    before, finding.status = finding.status, body.status
    ctx.db.add(
        FindingEvent(
            tenant_id=ctx.tenant_id,
            finding_id=finding_id,
            type="status_changed",
            actor_id=ctx.user_id,
            actor_name=ctx.user_name,
            status=body.status,
            reason=body.reason,
            note=body.note or None,
            created_at=datetime.now(UTC),
        )
    )
    audit(
        ctx,
        "finding.status_changed",
        "finding",
        finding_id,
        before=before,
        after=body.status,
        reason=body.reason,
    )
    ctx.db.commit()
    return _load_finding(ctx, finding_id)


# ---------------------------------------------------------------- compliance


class ComplianceSection(ApiModel):
    id: str
    title: str


class ComplianceControl(ApiModel):
    control_id: str
    title: str
    description: str
    section_id: str
    level: Literal[1, 2]
    assessment: Literal["automated", "manual"]
    # not_assessed: no check covers it yet, or its data couldn't be read in
    # every account. It is never counted as a pass.
    status: Literal["pass", "fail", "manual", "not_assessed"]
    failing_finding_ids: list[UUID]
    exception_finding_ids: list[UUID]
    assessed_account_ids: list[UUID] = Field(
        description="Accounts where every check for this control had the data it needed"
    )


class ComplianceFramework(ApiModel):
    id: str
    name: str
    version: str
    sections: list[ComplianceSection]
    controls: list[ComplianceControl]
    evaluated_at: datetime | None = Field(description="Null until the first scan finishes")


@lru_cache
def _framework() -> dict[str, Any]:
    path = Path(__file__).parents[1] / "data" / "cis_aws_v3.json"
    return json.loads(path.read_text(encoding="utf-8"))


@router.get("/compliance", tags=["Compliance"])
def get_compliance(
    ctx: Annotated[RequestContext, Depends(require("compliance:read"))],
) -> ComplianceFramework:
    """CIS AWS Foundations Benchmark results, from the latest scan of each account."""
    accounts = ctx.db.execute(select(CloudAccount.id, CloudAccount.last_scan_at)).all()

    scopes: dict[tuple[UUID, str], bool] = {}
    for s in ctx.db.scalars(select(DiscoveryScope)):
        key = (s.cloud_account_id, s.resource_type)
        scopes[key] = scopes.get(key, True) and s.complete

    # (account, control) pairs where a check couldn't decide
    uncertain: set[tuple[UUID, str]] = set()
    for account_id, controls in ctx.db.execute(
        select(CheckResult.cloud_account_id, CheckResult.controls)
        .join(Asset, Asset.id == CheckResult.asset_id)
        .where(Asset.lifecycle == "active", CheckResult.status != "not_applicable")
    ):
        uncertain.update((account_id, c) for c, status in controls.items() if status == "unknown")

    failing: dict[str, list[UUID]] = {}
    exceptions: dict[str, list[UUID]] = {}
    for finding_id, status, refs in ctx.db.execute(
        select(Finding.id, Finding.status, Finding.compliance_refs)
        .where(Finding.status != "resolved")
        .order_by(Finding.id)
    ):
        target = exceptions if status == "suppressed" else failing
        for ref in refs:
            target.setdefault(ref.removeprefix("CIS AWS "), []).append(finding_id)

    framework = _framework()
    controls = []
    for control in framework["controls"]:
        control_id = control["controlId"]
        rules = [r for r in RULES if control_id in r.controls]
        types = {t for r in rules for t in RULE_DEPENDENCIES[r.id]}
        assessed = [
            account_id
            for account_id, last_scan in accounts
            if rules
            and last_scan
            and all(scopes.get((account_id, t), False) for t in types)
            and (account_id, control_id) not in uncertain
        ]
        if control["assessment"] == "manual":
            status = "manual"
        elif control_id in failing:
            status = "fail"
        elif accounts and len(assessed) == len(accounts):
            status = "pass"
        else:
            status = "not_assessed"
        controls.append(
            ComplianceControl(
                control_id=control_id,
                title=control["title"],
                description=control["description"],
                section_id=control_id.split(".")[0],
                level=control["level"],
                assessment=control["assessment"],
                status=status,
                failing_finding_ids=failing.get(control_id, []),
                exception_finding_ids=exceptions.get(control_id, []),
                assessed_account_ids=assessed,
            )
        )
    return ComplianceFramework(
        id=framework["id"],
        name=framework["name"],
        version=framework["version"],
        sections=[ComplianceSection(**s) for s in framework["sections"]],
        controls=controls,
        evaluated_at=max((t for _, t in accounts if t), default=None),
    )


# ---------------------------------------------------------------- alerts


class AlertOut(ApiModel):
    id: UUID
    type: Literal[
        "new_finding",
        "connection_failed",
        "scan_failed",
        "finding_resolved",
        "remediation_failed",
        "remediation_pending",
    ]
    severity: Severity | None
    title: str
    message: str
    created_at: datetime
    read: bool
    finding_id: UUID | None
    account_id: UUID | None


class MarkAlertsReadInput(ApiInput):
    ids: Annotated[list[UUID], Field(max_length=500)] | Literal["all"]


@router.get("/alerts", tags=["Alerts"])
def list_alerts(
    ctx: Annotated[RequestContext, Depends(require("alerts:read"))], page: Paging
) -> Page[AlertOut]:
    query = select(Alert, AlertRead.alert_id.is_not(None)).outerjoin(
        AlertRead, and_(AlertRead.alert_id == Alert.id, AlertRead.user_id == ctx.user_id)
    )
    rows = ctx.db.execute(
        query.order_by(Alert.created_at.desc(), Alert.id).limit(page.limit).offset(page.offset)
    )
    items = [
        AlertOut(
            id=a.id,
            type=a.type,
            severity=a.severity,
            title=a.title,
            message=a.message,
            created_at=a.created_at,
            read=read,
            finding_id=a.finding_id,
            account_id=a.cloud_account_id,
        )
        for a, read in rows
    ]
    total = ctx.db.scalar(select(func.count()).select_from(Alert)) or 0
    return Page(items=items, total=total, limit=page.limit, offset=page.offset)


@router.post("/alerts/read", status_code=204, tags=["Alerts"])
def mark_alerts_read(
    body: MarkAlertsReadInput, ctx: Annotated[RequestContext, Depends(require("alerts:read"))]
) -> None:
    """Mark alerts as read for you. It doesn't change them for your colleagues."""
    query = select(Alert.id)
    if body.ids != "all":
        query = query.where(Alert.id.in_(body.ids))
    ids = ctx.db.scalars(query).all()
    if ids:
        ctx.db.execute(
            upsert(AlertRead.__table__).on_conflict_do_nothing(),
            [{"tenant_id": ctx.tenant_id, "alert_id": i, "user_id": ctx.user_id} for i in ids],
        )
        ctx.db.commit()


# ---------------------------------------------------------------- remediations


class RemediationOut(ApiModel):
    id: UUID
    finding_id: UUID
    finding_title: str
    severity: Severity
    rule_id: str
    asset_id: UUID
    resource_name: str
    resource_type: str
    account_id: UUID
    region: str
    status: Literal[
        "pending_approval",
        "running",
        "verifying",
        "completed",
        "failed",
        "rejected",
        "cancelled",
        "rolled_back",
    ]
    requested_by: str
    requested_at: datetime


class RemediationSettings(ApiModel):
    require_second_approver: bool
    execution_available: bool = Field(
        description="False: the platform has read-only access and can't apply fixes"
    )


@router.get("/remediations", tags=["Remediation"])
def list_remediations(
    ctx: Annotated[RequestContext, Depends(require("remediations:read"))], page: Paging
) -> Page[RemediationOut]:
    """Always empty for now: automatic fixes need write access, which isn't requested yet."""
    query = (
        select(Remediation, Finding, Asset)
        .join(Finding, Finding.id == Remediation.finding_id)
        .join(Asset, Asset.id == Finding.asset_id)
    )
    rows = ctx.db.execute(
        query.order_by(Remediation.requested_at.desc(), Remediation.id)
        .limit(page.limit)
        .offset(page.offset)
    )
    items = [
        RemediationOut(
            id=r.id,
            finding_id=f.id,
            finding_title=f.title,
            severity=f.severity,
            rule_id=f.rule_id,
            asset_id=a.id,
            resource_name=a.name,
            resource_type=a.resource_type,
            account_id=f.cloud_account_id,
            region=a.region,
            status=r.status,
            requested_by=r.requested_by,
            requested_at=r.requested_at,
        )
        for r, f, a in rows
    ]
    total = ctx.db.scalar(select(func.count()).select_from(Remediation)) or 0
    return Page(items=items, total=total, limit=page.limit, offset=page.offset)


@router.get("/remediations/settings", tags=["Remediation"])
def get_remediation_settings(
    ctx: Annotated[RequestContext, Depends(require("remediations:read"))],
) -> RemediationSettings:
    required = ctx.db.scalar(
        select(Tenant.require_second_approver).where(Tenant.id == ctx.tenant_id)
    )
    return RemediationSettings(require_second_approver=bool(required), execution_available=False)
