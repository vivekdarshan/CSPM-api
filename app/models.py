"""Database tables as Python classes.

The SQL migrations in CSPM-database own the schema. These classes only map it,
and a test checks that the two match.
"""

from datetime import date, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import ARRAY, DateTime, MetaData, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    metadata = MetaData(schema="cspm")
    type_annotation_map = {
        str: Text,
        datetime: DateTime(timezone=True),
        list[str]: ARRAY(Text),
        dict[str, Any]: JSONB,
        dict[str, Any] | None: JSONB,
        list[dict[str, Any]]: JSONB,
    }


def _id():
    return mapped_column(primary_key=True, default=uuid4)


def _now():
    """Set by the database."""
    return mapped_column(server_default=func.now())


class Role(Base):
    __tablename__ = "roles"
    key: Mapped[str] = mapped_column(primary_key=True)
    name: Mapped[str]
    description: Mapped[str]
    permissions: Mapped[list[str]]


class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[UUID] = _id()
    name: Mapped[str]
    require_second_approver: Mapped[bool]
    created_at: Mapped[datetime] = _now()


class User(Base):
    """password_hash is left out on purpose: the API login cannot read it."""

    __tablename__ = "users"
    id: Mapped[UUID] = _id()
    email: Mapped[str]
    full_name: Mapped[str]
    is_active: Mapped[bool]
    created_at: Mapped[datetime] = _now()


class TenantMember(Base):
    __tablename__ = "tenant_members"
    id: Mapped[UUID] = _id()
    tenant_id: Mapped[UUID]
    user_id: Mapped[UUID]
    role_key: Mapped[str]
    created_at: Mapped[datetime] = _now()


class Invitation(Base):
    __tablename__ = "invitations"
    id: Mapped[UUID] = _id()
    tenant_id: Mapped[UUID]
    email: Mapped[str]
    role_key: Mapped[str]
    token_hash: Mapped[bytes]
    invited_by: Mapped[UUID]
    created_at: Mapped[datetime] = _now()
    expires_at: Mapped[datetime]
    accepted_at: Mapped[datetime | None]


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[UUID] = _id()
    tenant_id: Mapped[UUID]
    actor_id: Mapped[UUID | None]
    actor_name: Mapped[str]
    action: Mapped[str]
    target_type: Mapped[str | None]
    target_id: Mapped[str | None]
    ip: Mapped[str | None]
    details: Mapped[dict[str, Any]]
    created_at: Mapped[datetime] = _now()


class AwsConnectionSetup(Base):
    __tablename__ = "aws_connection_setups"
    id: Mapped[UUID] = _id()
    tenant_id: Mapped[UUID]
    external_id: Mapped[str]
    created_by: Mapped[UUID]
    created_at: Mapped[datetime] = _now()
    expires_at: Mapped[datetime]
    used_at: Mapped[datetime | None]


class CloudAccount(Base):
    __tablename__ = "cloud_accounts"
    id: Mapped[UUID] = _id()
    tenant_id: Mapped[UUID]
    provider: Mapped[str]
    name: Mapped[str]
    provider_account_id: Mapped[str]
    environment: Mapped[str]
    scan_all_regions: Mapped[bool]
    regions: Mapped[list[str]]
    status: Mapped[str]
    status_message: Mapped[str | None]
    role_arn: Mapped[str]
    trust_external_id: Mapped[str]
    connection_checks: Mapped[list[dict[str, Any]]]
    connection_checked_at: Mapped[datetime]
    connected_at: Mapped[datetime] = _now()
    last_scan_at: Mapped[datetime | None]
    last_discovery_at: Mapped[datetime | None]


class ScanRun(Base):
    __tablename__ = "scan_runs"
    id: Mapped[UUID] = _id()
    tenant_id: Mapped[UUID]
    cloud_account_id: Mapped[UUID]
    trigger: Mapped[str]
    status: Mapped[str] = mapped_column(default="queued")
    requested_by: Mapped[UUID | None]
    queued_at: Mapped[datetime] = _now()
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    assets_scanned: Mapped[int | None]
    findings_found: Mapped[int | None]
    error: Mapped[str | None]
    attempts: Mapped[int] = mapped_column(default=0)
    locked_by: Mapped[str | None]
    lease_expires_at: Mapped[datetime | None]
    progress: Mapped[dict[str, Any] | None]
    progress_updated_at: Mapped[datetime | None]


class DiscoveryScope(Base):
    __tablename__ = "discovery_scopes"
    tenant_id: Mapped[UUID]
    cloud_account_id: Mapped[UUID] = mapped_column(primary_key=True)
    resource_type: Mapped[str] = mapped_column(primary_key=True)
    region: Mapped[str] = mapped_column(primary_key=True)
    complete: Mapped[bool]
    error: Mapped[str | None]
    last_attempt_at: Mapped[datetime]
    last_success_at: Mapped[datetime | None]


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[UUID] = _id()
    tenant_id: Mapped[UUID]
    cloud_account_id: Mapped[UUID]
    category: Mapped[str]
    resource_type: Mapped[str]
    resource_id: Mapped[str]
    name: Mapped[str]
    region: Mapped[str]
    scope_region: Mapped[str]
    tags: Mapped[dict[str, Any]]
    configuration: Mapped[dict[str, Any]]
    exposure: Mapped[str]
    lifecycle: Mapped[str]
    lifecycle_changed_at: Mapped[datetime | None]
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]


class CheckResult(Base):
    __tablename__ = "check_results"
    tenant_id: Mapped[UUID]
    cloud_account_id: Mapped[UUID]
    asset_id: Mapped[UUID] = mapped_column(primary_key=True)
    rule_id: Mapped[str] = mapped_column(primary_key=True)
    status: Mapped[str]
    reason: Mapped[str]
    evidence: Mapped[dict[str, Any]]
    controls: Mapped[dict[str, Any]]
    evaluated_at: Mapped[datetime]


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[UUID] = _id()
    tenant_id: Mapped[UUID]
    cloud_account_id: Mapped[UUID]
    asset_id: Mapped[UUID]
    rule_id: Mapped[str]
    title: Mapped[str]
    description: Mapped[str]
    severity: Mapped[str]
    status: Mapped[str]
    category: Mapped[str]
    exposure: Mapped[str]
    evidence: Mapped[dict[str, Any]]
    compliance_refs: Mapped[list[str]]
    cli_command: Mapped[str | None]
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]
    resolved_at: Mapped[datetime | None]


class FindingEvent(Base):
    __tablename__ = "finding_events"
    id: Mapped[UUID] = _id()
    tenant_id: Mapped[UUID]
    finding_id: Mapped[UUID]
    type: Mapped[str]
    actor_id: Mapped[UUID | None]
    actor_name: Mapped[str]
    status: Mapped[str | None]
    reason: Mapped[str | None]
    note: Mapped[str | None]
    created_at: Mapped[datetime] = _now()


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[UUID] = _id()
    tenant_id: Mapped[UUID]
    type: Mapped[str]
    severity: Mapped[str | None]
    title: Mapped[str]
    message: Mapped[str]
    finding_id: Mapped[UUID | None]
    cloud_account_id: Mapped[UUID | None]
    created_at: Mapped[datetime] = _now()


class AlertRead(Base):
    __tablename__ = "alert_reads"
    tenant_id: Mapped[UUID]
    alert_id: Mapped[UUID] = mapped_column(primary_key=True)
    user_id: Mapped[UUID] = mapped_column(primary_key=True)
    read_at: Mapped[datetime] = _now()


class Remediation(Base):
    __tablename__ = "remediations"
    id: Mapped[UUID] = _id()
    tenant_id: Mapped[UUID]
    finding_id: Mapped[UUID]
    status: Mapped[str]
    requested_by: Mapped[str]
    requested_at: Mapped[datetime] = _now()
    details: Mapped[dict[str, Any]]


class PostureSnapshot(Base):
    __tablename__ = "posture_snapshots"
    tenant_id: Mapped[UUID] = mapped_column(primary_key=True)
    day: Mapped[date] = mapped_column(primary_key=True)
    score: Mapped[int]
    critical: Mapped[int]
    high: Mapped[int]
    medium: Mapped[int]
    low: Mapped[int]
    informational: Mapped[int]
