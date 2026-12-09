"""Evaluates the rules and saves a scan's results in one transaction."""

import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import Engine, delete, func, insert, select, tuple_
from sqlalchemy.dialects.postgresql import insert as upsert
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.audit import write_audit
from app.core.db import tenant_transaction
from app.core.posture import OPEN_STATUSES, open_counts, score
from app.models import (
    Alert,
    Asset,
    CheckResult,
    CloudAccount,
    DiscoveryScope,
    Finding,
    FindingEvent,
    PostureSnapshot,
    ScanRun,
)
from app.scanning.progress import NullReporter, ProgressReporter
from app.scanning.rules import RULES, RULES_BY_ID
from app.scanning.types import (
    EXPOSURE_RANK,
    SEVERITY_RANK,
    DiscoveredAsset,
    Discovery,
    Result,
    Rule,
)

log = logging.getLogger(__name__)

ALERT_SEVERITIES = ("critical", "high")
# A first scan can find hundreds of problems. Above this, send one summary.
MAX_FINDING_ALERTS = 20
BATCH = 500


class LeaseLost(Exception):
    """Another worker took over this scan, or the account was disconnected."""


@dataclass(frozen=True)
class Job:
    scan_id: UUID
    tenant_id: UUID
    account_id: UUID
    attempt: int
    worker: str


def evaluate(
    discovery: Discovery, reporter: ProgressReporter | None = None
) -> list[tuple[DiscoveredAsset, Rule, Result]]:
    reporter = reporter or NullReporter()
    pairs = [(rule, asset) for rule in RULES for asset in discovery.of_type(rule.resource_type)]
    reporter.update(
        force=True, phase="evaluating", checksDone=0, checksTotal=len(pairs), findings=0
    )
    results = []
    for rule, asset in pairs:
        try:
            result = rule.evaluate(asset, discovery)
        except Exception as e:  # a bug in one rule must not count as a pass
            log.error("Rule %s failed: %s", rule.id, type(e).__name__)
            result = Result(
                "unknown",
                "This check couldn't be completed.",
                exposure="unknown",
                controls=dict.fromkeys(rule.controls, "unknown"),
            )
        results.append((asset, rule, result))
        reporter.update(add={"checksDone": 1, "findings": int(result.status == "fail")})
    reporter.update(force=True, phase="saving")
    return results


def asset_exposure(results: list[Result]) -> str:
    """The highest exposure from an asset's checks."""
    exposures = {r.exposure for r in results}
    worst = max(exposures & EXPOSURE_RANK.keys(), key=EXPOSURE_RANK.__getitem__, default="none")
    # Don't show "none" or "potential" if another check couldn't tell
    if "unknown" in exposures and EXPOSURE_RANK[worst] < EXPOSURE_RANK["likely"]:
        return "unknown"
    return worst


def lock_job(db: Session, job: Job) -> tuple[ScanRun, CloudAccount]:
    """Lock the scan and account, checking this worker still owns the scan."""
    run = db.scalar(
        select(ScanRun)
        .where(
            ScanRun.id == job.scan_id,
            ScanRun.status == "running",
            ScanRun.locked_by == job.worker,
            ScanRun.attempts == job.attempt,
        )
        .with_for_update()
    )
    account = db.scalar(
        select(CloudAccount).where(CloudAccount.id == job.account_id).with_for_update()
    )
    if run is None or account is None:
        raise LeaseLost
    return run, account


def add_alert(db: Session, job: Job, type_: str, title: str, message: str, **extra) -> None:
    db.execute(
        insert(Alert.__table__)
        .inline()
        .values(
            id=uuid4(),
            tenant_id=job.tenant_id,
            cloud_account_id=job.account_id,
            type=type_,
            title=title,
            message=message,
            **extra,
        )
    )


def _save_assets(
    db: Session,
    job: Job,
    discovery: Discovery,
    exposures: dict[tuple[str, str, str], str],
    now: datetime,
) -> tuple[dict[tuple[str, str, str], UUID], dict[UUID, str]]:
    """Returns the IDs of the assets found, and of those gone (with the reason)."""
    existing = {
        (a.resource_type, a.region, a.resource_id): a
        for a in db.scalars(select(Asset).where(Asset.cloud_account_id == job.account_id))
    }
    ids: dict[tuple[str, str, str], UUID] = {}
    for found in discovery.assets:
        if found.key in ids:
            continue
        values = {
            "category": found.category,
            "name": found.name,
            "scope_region": found.scope_region,
            "tags": found.tags,
            "configuration": found.configuration,
            "exposure": exposures.get(found.key, "none"),
            "last_seen_at": now,
        }
        asset = existing.get(found.key)
        if asset is None:
            asset = Asset(
                id=uuid4(),
                tenant_id=job.tenant_id,
                cloud_account_id=job.account_id,
                resource_type=found.resource_type,
                resource_id=found.resource_id,
                region=found.region,
                lifecycle="active",
                first_seen_at=now,
                **values,
            )
            db.add(asset)
        else:
            for name, value in values.items():
                setattr(asset, name, value)
            if asset.lifecycle != "active":
                asset.lifecycle, asset.lifecycle_changed_at = "active", now
        ids[found.key] = asset.id

    scopes = {(s.resource_type, s.region): s.complete for s in discovery.scopes}
    # Asset ID -> its new lifecycle: deleted or not_visible
    gone: dict[UUID, str] = {}
    for key, asset in existing.items():
        if key in ids or asset.lifecycle != "active":
            continue
        complete = scopes.get((asset.resource_type, asset.scope_region))
        if complete is False:
            continue  # it may still exist: the listing failed part-way
        asset.lifecycle = "deleted" if complete else "not_visible"
        asset.lifecycle_changed_at = now
        gone[asset.id] = asset.lifecycle
    db.flush()
    return ids, gone


def _save_scopes(db: Session, job: Job, discovery: Discovery, now: datetime) -> None:
    table = DiscoveryScope.__table__
    current = [(s.resource_type, s.region) for s in discovery.scopes]
    db.execute(
        delete(table).where(
            table.c.cloud_account_id == job.account_id,
            tuple_(table.c.resource_type, table.c.region).not_in(current),
        )
    )
    statement = upsert(table).values(
        [
            {
                "tenant_id": job.tenant_id,
                "cloud_account_id": job.account_id,
                "resource_type": s.resource_type,
                "region": s.region,
                "complete": s.complete,
                "error": s.error,
                "last_attempt_at": now,
                "last_success_at": now if s.complete else None,
            }
            for s in discovery.scopes
        ]
    )
    new = statement.excluded
    db.execute(
        statement.on_conflict_do_update(
            index_elements=["cloud_account_id", "resource_type", "region"],
            set_={
                "complete": new.complete,
                "error": new.error,
                "last_attempt_at": new.last_attempt_at,
                # Keep the previous success if this attempt failed
                "last_success_at": func.coalesce(new.last_success_at, table.c.last_success_at),
            },
        )
    )


def _save_check_results(
    db: Session,
    job: Job,
    results: list[tuple[UUID, Rule, Result]],
    gone: dict[UUID, str],
    now: datetime,
) -> None:
    table = CheckResult.__table__
    in_account = table.c.cloud_account_id == job.account_id
    db.execute(delete(table).where(in_account, table.c.rule_id.not_in(list(RULES_BY_ID))))
    if gone:
        db.execute(delete(table).where(in_account, table.c.asset_id.in_(list(gone))))
    rows = [
        {
            "tenant_id": job.tenant_id,
            "cloud_account_id": job.account_id,
            "asset_id": asset_id,
            "rule_id": rule.id,
            "status": result.status,
            "reason": result.reason,
            "evidence": result.evidence,
            "controls": result.controls,
            "evaluated_at": now,
        }
        for asset_id, rule, result in results
    ]
    for start in range(0, len(rows), BATCH):
        statement = upsert(table).values(rows[start : start + BATCH])
        columns = ("status", "reason", "evidence", "controls", "evaluated_at")
        db.execute(
            statement.on_conflict_do_update(
                index_elements=["asset_id", "rule_id"],
                set_={c: statement.excluded[c] for c in columns},
            )
        )


def _got_worse(finding: Finding, result: Result) -> bool:
    if SEVERITY_RANK[result.severity] > SEVERITY_RANK[finding.severity]:
        return True
    before, after = EXPOSURE_RANK.get(finding.exposure), EXPOSURE_RANK.get(result.exposure)
    return before is not None and after is not None and after > before


def _save_findings(
    db: Session,
    job: Job,
    account_name: str,
    results: list[tuple[UUID, Rule, Result]],
    names: dict[UUID, str],
    gone: dict[UUID, str],
    now: datetime,
) -> None:
    existing = {
        (f.asset_id, f.rule_id): f
        for f in db.scalars(
            select(Finding).where(Finding.cloud_account_id == job.account_id).with_for_update()
        )
    }
    product = get_settings().product_name
    to_alert: list[Finding] = []

    def event(finding: Finding, type_: str, status: str | None, note: str | None = None) -> None:
        db.add(
            FindingEvent(
                tenant_id=job.tenant_id,
                finding_id=finding.id,
                type=type_,
                actor_name=product,
                status=status,
                note=note,
                created_at=now,
            )
        )

    def resolve(finding: Finding, note: str, how: str) -> None:
        """how: resolved_by_scan (the problem is gone, so it was fixed),
        resource_removed (the resource itself is gone), or status_changed
        (closed without proof either way)."""
        was_open = finding.status in OPEN_STATUSES
        finding.status, finding.resolved_at = "resolved", now
        event(finding, how, "resolved", note)
        if how != "status_changed" and was_open and finding.severity in ALERT_SEVERITIES:
            add_alert(
                db,
                job,
                "finding_resolved",
                f"Resolved: {finding.title}",
                f"{names.get(finding.asset_id, 'A resource')} in {account_name}. {note}",
                severity=finding.severity,
                finding_id=finding.id,
            )

    for asset_id, rule, result in results:
        finding = existing.get((asset_id, rule.id))
        if result.status == "unknown":
            continue  # no evidence either way, so leave the finding alone
        if result.status != "fail":
            if finding and finding.status != "resolved":
                resolve(finding, result.reason, "resolved_by_scan")
            continue

        values = {
            "title": result.title or rule.title,
            "description": result.reason,
            "severity": result.severity,
            "category": rule.category,
            "exposure": result.exposure,
            "evidence": result.evidence,
            "compliance_refs": [
                f"CIS AWS {c}" for c, status in result.controls.items() if status == "fail"
            ],
            "cli_command": result.cli,
            "last_seen_at": now,
        }
        if finding is None:
            finding = Finding(
                id=uuid4(),
                tenant_id=job.tenant_id,
                cloud_account_id=job.account_id,
                asset_id=asset_id,
                rule_id=rule.id,
                status="open",
                first_seen_at=now,
                **values,
            )
            db.add(finding)
            db.flush()  # its events and alerts refer to it
            event(finding, "detected", "open")
            to_alert.append(finding)
            continue

        worse = _got_worse(finding, result)
        reopened = None
        if finding.status == "resolved":
            reopened = "Found again by a scan."
        elif finding.status == "suppressed" and worse:
            # It was accepted at a lower risk, so someone should look again
            reopened = "Reopened because the severity or exposure increased."
        for name, value in values.items():
            setattr(finding, name, value)
        if reopened:
            finding.status, finding.resolved_at = "open", None
            event(finding, "detected", "open", reopened)
            to_alert.append(finding)
        elif worse and finding.status in OPEN_STATUSES:
            to_alert.append(finding)

    for finding in existing.values():
        if finding.status == "resolved":
            continue
        if finding.asset_id in gone:
            if gone[finding.asset_id] == "deleted":
                resolve(finding, "The resource was deleted.", "resource_removed")
            else:
                resolve(
                    finding,
                    "This region is no longer scanned. The problem may still be there.",
                    "status_changed",
                )
        elif finding.rule_id not in RULES_BY_ID:
            resolve(finding, "This check was retired.", "status_changed")

    urgent = [f for f in to_alert if f.severity in ALERT_SEVERITIES]
    if len(urgent) > MAX_FINDING_ALERTS:
        critical = sum(f.severity == "critical" for f in urgent)
        add_alert(
            db,
            job,
            "new_finding",
            f"{len(urgent)} serious findings in {account_name}",
            f"{critical} critical and {len(urgent) - critical} high. Open Findings to review them.",
            severity="critical" if critical else "high",
        )
    else:
        for finding in urgent:
            add_alert(
                db,
                job,
                "new_finding",
                finding.title,
                f"{names.get(finding.asset_id, 'A resource')} in {account_name}."
                f" {finding.description}",
                severity=finding.severity,
                finding_id=finding.id,
            )
    db.flush()


def save_snapshot(db: Session, tenant_id: UUID) -> None:
    counts = open_counts(db)
    values = {"score": score(counts), **counts.model_dump()}
    db.execute(
        upsert(PostureSnapshot.__table__)
        .values(tenant_id=tenant_id, day=datetime.now(UTC).date(), **values)
        .on_conflict_do_update(index_elements=["tenant_id", "day"], set_=values)
    )


def save_scan(
    engine: Engine, job: Job, discovery: Discovery, reporter: ProgressReporter | None = None
) -> str:
    """Save everything, or nothing. Returns the scan's final status."""
    evaluated = evaluate(discovery, reporter)
    by_asset: dict[tuple[str, str, str], list[Result]] = {}
    for asset, _, result in evaluated:
        by_asset.setdefault(asset.key, []).append(result)
    exposures = {key: asset_exposure(results) for key, results in by_asset.items()}

    now = datetime.now(UTC)
    with tenant_transaction(engine, job.tenant_id) as db:
        run, account = lock_job(db, job)
        _save_scopes(db, job, discovery, now)

        if not any(s.complete for s in discovery.scopes if s.resource_type != "AWS::Account"):
            run.status, run.finished_at = "failed", now
            run.error = "Nothing could be read. Check the role's permissions."
            run.locked_by = run.lease_expires_at = None
            add_alert(db, job, "scan_failed", f"Scan failed: {account.name}", run.error)
        else:
            ids, gone = _save_assets(db, job, discovery, exposures, now)
            results = {
                (ids[asset.key], rule.id): (ids[asset.key], rule, result)
                for asset, rule, result in evaluated
            }
            unique = list(results.values())
            names = dict(
                db.execute(
                    select(Asset.id, Asset.name).where(Asset.cloud_account_id == job.account_id)
                ).all()
            )
            _save_check_results(db, job, unique, gone, now)
            _save_findings(db, job, account.name, unique, names, gone, now)

            problems = discovery.problems + sum(
                result.status == "unknown" for _, _, result in unique
            )
            run.status = "partial" if problems else "succeeded"
            run.finished_at = now
            run.assets_scanned = len(ids)
            run.findings_found = db.scalar(
                select(func.count())
                .select_from(Finding)
                .where(
                    Finding.cloud_account_id == job.account_id,
                    Finding.status.in_(OPEN_STATUSES),
                )
            )
            if problems:
                failed = sorted({s.region for s in discovery.scopes if not s.complete})
                where = f" Regions affected: {', '.join(failed)}." if failed else ""
                run.error = f"Some resources or settings couldn't be read.{where}"
            run.locked_by = run.lease_expires_at = None
            account.last_scan_at = now
            if all(s.complete for s in discovery.scopes):
                account.last_discovery_at = now
            # Re-read under the lock above, so a change made mid-scan is kept
            if account.scan_all_regions:
                account.regions = discovery.regions
            save_snapshot(db, job.tenant_id)

        status = run.status
        write_audit(
            db,
            job.tenant_id,
            f"scan.{status}",
            actor_name=get_settings().product_name,
            target_type="cloud_account",
            target_id=job.account_id,
            details={
                "scanId": str(job.scan_id),
                "assets": run.assets_scanned,
                "findings": run.findings_found,
            },
        )
    return status
