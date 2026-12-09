"""Background worker: runs queued scans and queues scheduled ones.

    python -m app.worker.main

It is a separate process from the API. Run more copies to scan more accounts
at once: each one claims different scans.
"""

import logging
import os
import signal
import socket
import threading
import time
from datetime import UTC, datetime, timedelta

from sqlalchemy import Engine, text, update
from sqlalchemy.exc import SQLAlchemyError

from app.aws.sessions import (
    AWS_ERRORS,
    PlatformAwsError,
    RoleAccessDenied,
    enabled_regions,
    error_code,
    scan_session,
)
from app.config import get_settings
from app.core.audit import write_audit
from app.core.db import tenant_transaction, worker_engine
from app.models import CloudAccount, ScanRun
from app.scanning.discovery import discover
from app.scanning.engine import Job, LeaseLost, add_alert, lock_job, save_scan
from app.scanning.progress import ProgressReporter

log = logging.getLogger("cspm.worker")

LEASE = timedelta(minutes=3)
HEARTBEAT_SECONDS = 30
MAX_ATTEMPTS = 3
POLL_SECONDS = 3
SCHEDULE_SECONDS = 60


class NoRegions(Exception):
    """None of the regions chosen for this account are enabled in AWS."""


class AccountMismatch(Exception):
    """The role now belongs to a different AWS account."""


def claim(engine: Engine, worker: str) -> Job | None:
    with tenant_transaction(engine, None) as db:
        row = db.execute(
            text("SELECT * FROM cspm.worker_claim_scan(:worker, :lease, :max)"),
            {"worker": worker, "lease": LEASE, "max": MAX_ATTEMPTS},
        ).one_or_none()
    if row is None:
        return None
    return Job(row.scan_id, row.tenant_id, row.cloud_account_id, row.attempt, worker)


def enqueue_due(engine: Engine) -> int:
    every = timedelta(hours=get_settings().scan_interval_hours)
    with tenant_transaction(engine, None) as db:
        return db.scalar(text("SELECT cspm.worker_enqueue_due_scans(:every)"), {"every": every})


def _heartbeat(engine: Engine, job: Job, done: threading.Event) -> None:
    """Keep the lease while the scan runs. If this process dies, it runs out."""
    while not done.wait(HEARTBEAT_SECONDS):
        try:
            with tenant_transaction(engine, job.tenant_id) as db:
                db.execute(
                    update(ScanRun.__table__)
                    .where(
                        ScanRun.id == job.scan_id,
                        ScanRun.status == "running",
                        ScanRun.locked_by == job.worker,
                        ScanRun.attempts == job.attempt,
                    )
                    .values(lease_expires_at=datetime.now(UTC) + LEASE)
                )
        except SQLAlchemyError as e:
            log.warning("Couldn't extend the lease on %s: %s", job.scan_id, type(e).__name__)


def _save_progress(engine: Engine, job: Job, state: dict) -> None:
    """Only while this worker still owns the scan. Never stops the scan."""
    try:
        with tenant_transaction(engine, job.tenant_id) as db:
            db.execute(
                update(ScanRun.__table__)
                .where(
                    ScanRun.id == job.scan_id,
                    ScanRun.status == "running",
                    ScanRun.locked_by == job.worker,
                    ScanRun.attempts == job.attempt,
                )
                .values(progress=state, progress_updated_at=datetime.now(UTC))
            )
    except SQLAlchemyError as e:
        log.warning("Couldn't save progress for %s: %s", job.scan_id, type(e).__name__)


def _fail(engine: Engine, job: Job, message: str, *, connection_lost: bool = False) -> None:
    with tenant_transaction(engine, job.tenant_id) as db:
        run, account = lock_job(db, job)
        run.status, run.finished_at, run.error = "failed", datetime.now(UTC), message
        run.locked_by = run.lease_expires_at = None
        if connection_lost:
            if account.status != "error":
                add_alert(db, job, "connection_failed", f"Connection lost: {account.name}", message)
            account.status, account.status_message = "error", message
        else:
            add_alert(db, job, "scan_failed", f"Scan failed: {account.name}", message)
        write_audit(
            db,
            job.tenant_id,
            "scan.failed",
            actor_name=get_settings().product_name,
            target_type="cloud_account",
            target_id=job.account_id,
            details={"scanId": str(job.scan_id), "reason": message},
        )


def _scan(engine: Engine, job: Job) -> str:
    reporter = ProgressReporter(lambda state: _save_progress(engine, job, state))
    # A retried scan starts again, so clear what the last attempt reported
    reporter.update(force=True, phase="connecting")
    with tenant_transaction(engine, job.tenant_id) as db:
        account = db.get(CloudAccount, job.account_id)
        if account is None:
            raise LeaseLost
    # The transaction is closed here: none stays open during AWS calls

    session_name = f"vigil-scan-{job.scan_id.hex[:12]}"

    def record_access() -> None:
        with tenant_transaction(engine, job.tenant_id) as db:
            write_audit(
                db,
                job.tenant_id,
                "aws.role_assumed",
                actor_name=get_settings().product_name,
                target_type="cloud_account",
                target_id=job.account_id,
                # The session name is also in the customer's CloudTrail logs
                details={"roleArn": account.role_arn, "sessionName": session_name},
            )

    session = scan_session(account.role_arn, account.trust_external_id, session_name, record_access)
    actual = session.client("sts").get_caller_identity()["Account"]
    if actual != account.provider_account_id:
        raise AccountMismatch

    enabled = enabled_regions(session)
    regions = enabled
    if not account.scan_all_regions:
        regions = [r for r in account.regions if r in enabled]
        if not regions:
            raise NoRegions
    found = discover(session, account.provider_account_id, regions, reporter)
    return save_scan(engine, job, found, reporter)


def run_job(engine: Engine, job: Job) -> None:
    done = threading.Event()
    heartbeat = threading.Thread(target=_heartbeat, args=(engine, job, done), daemon=True)
    heartbeat.start()
    started = time.monotonic()
    try:
        status = _scan(engine, job)
        log.info("Scan %s %s in %.0fs", job.scan_id, status, time.monotonic() - started)
    except LeaseLost:
        log.warning("Scan %s was taken over or its account was removed", job.scan_id)
    except Exception as e:
        lost = False
        if isinstance(e, RoleAccessDenied):
            lost = True
            message = (
                "AWS refused access to the role. It may have been deleted, or its trust policy"
                " may have changed."
            )
        elif isinstance(e, AccountMismatch):
            lost, message = True, "The role now belongs to a different AWS account."
        elif isinstance(e, PlatformAwsError):
            message = "The scanner couldn't sign in to AWS. This isn't a problem with your account."
        elif isinstance(e, AWS_ERRORS):
            message = f"AWS returned an error: {error_code(e)}."
        elif isinstance(e, NoRegions):
            message = "None of the selected regions are enabled in this account."
        else:
            message = "Something went wrong on our side. Try again."
        # Log the type only: a traceback can include customer data
        log.error("Scan %s failed: %s", job.scan_id, type(e).__name__)
        try:
            _fail(engine, job, message, connection_lost=lost)
        except LeaseLost:
            log.warning("Scan %s was taken over or its account was removed", job.scan_id)
    finally:
        done.set()
        heartbeat.join(timeout=5)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    # Their debug logs include credentials
    for name in ("boto3", "botocore", "urllib3"):
        logging.getLogger(name).setLevel(logging.WARNING)

    stop = threading.Event()
    for name in (signal.SIGINT, signal.SIGTERM):
        signal.signal(name, lambda *_: stop.set())

    engine = worker_engine()
    worker = f"{socket.gethostname()}-{os.getpid()}"
    log.info("Worker %s started", worker)
    next_schedule = 0.0
    while not stop.is_set():
        try:
            if time.monotonic() >= next_schedule:
                next_schedule = time.monotonic() + SCHEDULE_SECONDS
                if queued := enqueue_due(engine):
                    log.info("Queued %d scheduled scans", queued)
            job = claim(engine, worker)
            if job:
                run_job(engine, job)  # on shutdown, the current scan finishes first
                continue
        except SQLAlchemyError as e:
            # A short database outage shouldn't stop the worker
            log.error("Database error: %s", type(e).__name__)
        stop.wait(POLL_SECONDS)
    log.info("Worker stopped")


if __name__ == "__main__":
    main()
