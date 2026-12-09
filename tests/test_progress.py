"""Live scan progress and the job-status API."""

import pytest
from sqlalchemy import text

from app.core.db import tenant_transaction, worker_engine
from app.models import ScanRun
from app.scanning.discovery import discover
from app.scanning.engine import evaluate, save_scan
from app.scanning.progress import ProgressReporter, percent
from app.worker import main as worker
from tests.conftest import add_account
from tests.helpers import OFF, bucket, discovery, group, queue, rule, start, user
from tests.test_aws import ACCOUNT_ID, aws  # noqa: F401 - fixture

OPEN_GROUP = group(rule("0.0.0.0/0", 22), public=1)


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        ({"phase": "queued"}, 0),
        ({"phase": "connecting"}, 0),
        ({"phase": "discovering", "scopesDone": 0, "scopesTotal": 40}, 5),
        ({"phase": "discovering", "scopesDone": 20, "scopesTotal": 40}, 42),
        ({"phase": "discovering", "scopesDone": 40, "scopesTotal": 40}, 80),
        ({"phase": "evaluating", "checksDone": 50, "checksTotal": 100}, 87),
        ({"phase": "evaluating", "checksDone": 0, "checksTotal": 0}, 80),
        ({"phase": "saving"}, 95),
        # Never past 100, whatever the counts say
        ({"phase": "evaluating", "checksDone": 500, "checksTotal": 100}, 95),
    ],
)
def test_percent_comes_from_finished_steps(state, expected):
    assert percent(state) == expected


def test_progress_is_saved_at_most_once_a_second():
    saved = []
    reporter = ProgressReporter(saved.append, min_interval=60)
    reporter.update(force=True, phase="discovering", scopesDone=0)
    for _ in range(50):
        reporter.update(add={"scopesDone": 1})
    assert len(saved) == 1
    assert reporter.state["scopesDone"] == 50
    reporter.update(force=True, phase="saving")
    assert saved[-1] == {"phase": "saving", "scopesDone": 50}


def test_discovery_and_evaluation_report_their_progress(aws):  # noqa: F811
    import boto3

    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="progress-test")
    states = []
    reporter = ProgressReporter(states.append, min_interval=0)
    found = discover(aws, ACCOUNT_ID, ["us-east-1", "eu-west-1"], reporter)

    # 4 global lists + trails + 4 regional lists in each of 2 regions
    assert reporter.state["scopesTotal"] == 13
    assert reporter.state["scopesDone"] == 13
    assert reporter.state["resources"] == len(found.assets)
    done = [s["scopesDone"] for s in states if s["phase"] == "discovering"]
    assert done == sorted(done)

    results = evaluate(found, reporter)
    final = reporter.state
    assert final["phase"] == "saving"
    assert final["checksDone"] == final["checksTotal"] == len(results)
    assert final["findings"] == sum(r.status == "fail" for _, _, r in results)


def test_results_stay_in_the_same_order(aws):  # noqa: F811
    regions = ["us-east-1", "eu-west-1", "eu-west-2"]
    first = discover(aws, ACCOUNT_ID, regions)
    second = discover(aws, ACCOUNT_ID, regions)
    assert [s.resource_type + s.region for s in first.scopes] == [
        s.resource_type + s.region for s in second.scopes
    ]


# ---------------------------------------------------------------- job-status API


def scan_status(member, scan_id):
    return member.get(f"/scans/{scan_id}")


@pytest.fixture
def account(owner):
    owner.account_id = add_account(owner)
    return owner


def test_a_queued_scan(account):
    run = account.post(f"/cloud-accounts/{account.account_id}/scans").json()
    progress = run["progress"]
    assert progress["phase"] == "queued"
    assert progress["percent"] == 0
    assert progress["resourcesDiscovered"] is None
    assert scan_status(account, run["id"]).json()["status"] == "queued"


def test_a_running_scan_shows_what_the_worker_reported(account):
    job = start(account.tenant_id, account.account_id)
    worker._save_progress(
        worker_engine(),
        job,
        {"phase": "discovering", "scopesDone": 26, "scopesTotal": 40, "resources": 128},
    )
    body = scan_status(account, job.scan_id).json()
    assert body["status"] == "running"
    progress = body["progress"]
    assert progress["phase"] == "discovering"
    assert progress["percent"] == 53
    assert (progress["scopesDone"], progress["scopesTotal"]) == (26, 40)
    assert progress["resourcesDiscovered"] == 128
    assert progress["updatedAt"]
    assert progress["stalled"] is False

    active = account.get("/scans", params={"active": "true"}).json()
    assert [s["id"] for s in active["items"]] == [str(job.scan_id)]


def test_only_the_worker_holding_the_lease_can_report_progress(account, database):
    job = start(account.tenant_id, account.account_id, "a")
    with database.connect() as db:
        db.execute(text("UPDATE cspm.scan_runs SET lease_expires_at = now() - interval '1 second'"))
    assert scan_status(account, job.scan_id).json()["progress"]["stalled"] is True
    replacement = worker.claim(worker_engine(), "b")
    worker._save_progress(worker_engine(), job, {"phase": "saving"})
    worker._save_progress(worker_engine(), replacement, {"phase": "connecting"})
    assert scan_status(account, job.scan_id).json()["progress"]["phase"] == "connecting"


def test_a_finished_scan_keeps_its_counts(account):
    job = start(account.tenant_id, account.account_id)
    found = discovery(OPEN_GROUP, bucket(publicPolicy=True, effectiveBlock=OFF), user())
    reporter = ProgressReporter(lambda s: worker._save_progress(worker_engine(), job, s))
    reporter.update(force=True, phase="discovering", scopesDone=7, scopesTotal=7, resources=3)
    assert save_scan(worker_engine(), job, found, reporter) == "succeeded"

    body = scan_status(account, job.scan_id).json()
    progress = body["progress"]
    assert (progress["phase"], progress["percent"]) == ("finished", 100)
    assert progress["resourcesDiscovered"] == body["assetsScanned"] == 3
    assert progress["checksEvaluated"] == progress["checksTotal"] == 6
    # Public bucket, open SSH and a console user without MFA
    assert progress["findingsDetected"] == 3
    assert account.get("/scans", params={"active": "true"}).json()["total"] == 0
    assert account.get("/scans").json()["total"] == 1


def test_the_worker_reports_progress_through_a_whole_scan(account, monkeypatch):
    seen = []
    real_save = worker._save_progress

    def record(engine, job, state):
        seen.append(state["phase"])
        real_save(engine, job, state)

    class Session:
        def client(self, *_):
            return self

        def get_caller_identity(self):
            return {"Account": "123456789012"}

    monkeypatch.setattr(worker, "_save_progress", record)
    monkeypatch.setattr(worker, "scan_session", lambda *a: Session())
    monkeypatch.setattr(worker, "enabled_regions", lambda _: ["us-east-1"])
    monkeypatch.setattr(worker, "discover", lambda s, a, r, reporter: discovery(OPEN_GROUP))
    worker.run_job(worker_engine(), start(account.tenant_id, account.account_id))
    assert seen[0] == "connecting"
    assert seen[-2:] == ["evaluating", "saving"]


def test_another_tenant_cannot_see_a_scan(account, other_owner):
    scan_id = queue(account.tenant_id, account.account_id)
    assert scan_status(other_owner, scan_id).status_code == 404
    assert other_owner.get("/scans").json()["total"] == 0


def test_progress_never_holds_more_than_counts(account, database):
    """It is shown to every role, so it must never carry customer data."""
    job = start(account.tenant_id, account.account_id)
    reporter = ProgressReporter(lambda s: worker._save_progress(worker_engine(), job, s))
    save_scan(worker_engine(), job, discovery(OPEN_GROUP, user()), reporter)
    with tenant_transaction(worker_engine(), account.tenant_id) as db:
        progress = db.get(ScanRun, job.scan_id).progress
    assert set(progress) <= {
        "phase",
        "scopesDone",
        "scopesTotal",
        "resources",
        "checksDone",
        "checksTotal",
        "findings",
    }
    assert all(isinstance(v, int) for k, v in progress.items() if k != "phase")


def test_an_unknown_scan_is_not_found(account):
    assert account.get("/scans/00000000-0000-0000-0000-000000000000").status_code == 404
