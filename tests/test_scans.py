"""The job queue, saving results, and what the screens then show."""

from datetime import timedelta

import pytest
from sqlalchemy import inspect, text

from app.aws.permissions import cloudformation_template
from app.aws.sessions import PlatformAwsError, RoleAccessDenied
from app.core.db import api_engine, tenant_transaction, worker_engine
from app.models import Base, PostureSnapshot
from app.scanning.engine import LeaseLost, save_scan
from app.scanning.types import BUCKET, IAM_USER, SECURITY_GROUP, Discovery, ScopeResult
from app.worker import main as worker
from scripts.export_openapi import OPENAPI, TEMPLATE, contract
from tests.conftest import add_account, join
from tests.helpers import (
    OFF,
    REGION,
    account,
    bucket,
    discovery,
    group,
    queue,
    rule,
    scan,
    start,
    trail,
    user,
)

OPEN_GROUP = group(rule("0.0.0.0/0", 22), public=1)
PUBLIC_BUCKET = dict(publicPolicy=True, effectiveBlock=OFF, bucketBlock=OFF)


@pytest.fixture
def env(owner):
    """Returns a function that runs a scan, and the signed-in owner."""
    account_id = add_account(owner)
    owner.account_id = account_id

    def run(*assets, failed=()):
        return scan(owner.tenant_id, account_id, discovery(*assets, failed=failed))

    return run, owner


def findings(member, **params):
    return member.get("/findings", params=params).json()["items"]


def alert_types(member):
    return [a["type"] for a in member.get("/alerts").json()["items"]]


# ---------------------------------------------------------------- the queue


def test_starting_a_scan_twice_returns_the_same_one(env):
    _, owner = env
    path = f"/cloud-accounts/{owner.account_id}/scans"
    first, second = owner.post(path), owner.post(path)
    assert first.status_code == 202
    assert first.json()["status"] == "queued"
    assert first.json()["id"] == second.json()["id"]
    assert owner.post("/scans").json()[0]["id"] == first.json()["id"]
    assert owner.get(path).json()["total"] == 1


def test_a_scan_is_claimed_by_only_one_worker(env):
    _, owner = env
    queue(owner.tenant_id, owner.account_id)
    assert worker.claim(worker_engine(), "a") is not None
    assert worker.claim(worker_engine(), "b") is None


def _expire_lease(database, job):
    with database.connect() as db:
        db.execute(
            text(
                "UPDATE cspm.scan_runs SET lease_expires_at = now() - interval '1 second'"
                " WHERE id = :id"
            ),
            {"id": job.scan_id},
        )


def test_a_dead_workers_scan_is_retried_and_its_late_results_are_ignored(env, database):
    _, owner = env
    first = start(owner.tenant_id, owner.account_id, "a")
    _expire_lease(database, first)
    second = worker.claim(worker_engine(), "b")
    assert (second.scan_id, second.attempt) == (first.scan_id, 2)
    with pytest.raises(LeaseLost):
        save_scan(worker_engine(), first, discovery(OPEN_GROUP))
    assert findings(owner) == []
    assert save_scan(worker_engine(), second, discovery(OPEN_GROUP)) == "succeeded"


def test_a_scan_that_keeps_crashing_is_marked_failed(env, database):
    _, owner = env
    job = start(owner.tenant_id, owner.account_id)
    for _ in range(worker.MAX_ATTEMPTS - 1):
        _expire_lease(database, job)
        job = worker.claim(worker_engine(), "a")
    _expire_lease(database, job)
    assert worker.claim(worker_engine(), "a") is None
    runs = owner.get(f"/cloud-accounts/{owner.account_id}/scans").json()["items"]
    assert runs[0]["status"] == "failed"


def test_disconnecting_during_a_scan_discards_its_results(env):
    _, owner = env
    job = start(owner.tenant_id, owner.account_id)
    assert owner.request("DELETE", f"/cloud-accounts/{owner.account_id}").status_code == 204
    with pytest.raises(LeaseLost):
        save_scan(worker_engine(), job, discovery(OPEN_GROUP))
    actions = [e["action"] for e in owner.get("/audit-logs").json()["items"]]
    assert "cloud_account.disconnected" in actions


def test_scheduled_scans_are_queued_once_when_due(env, database):
    _, owner = env
    worker.enqueue_due(worker_engine())
    path = f"/cloud-accounts/{owner.account_id}/scans"
    assert owner.get(path).json()["total"] == 0  # connected less than a day ago
    with database.connect() as db:
        db.execute(text("UPDATE cspm.cloud_accounts SET connected_at = now() - interval '2 days'"))
    worker.enqueue_due(worker_engine())
    worker.enqueue_due(worker_engine())
    runs = owner.get(path).json()
    assert runs["total"] == 1
    assert runs["items"][0]["trigger"] == "scheduled"


# ---------------------------------------------------------------- the worker


class FakeSession:
    def __init__(self, account_id="123456789012"):
        self.account_id = account_id

    def client(self, *_):
        return self

    def get_caller_identity(self):
        return {"Account": self.account_id}


def _run_worker(owner, monkeypatch, session=None, error=None, found=None):
    def open_session(role, external_id, name, on_assumed):
        if error:
            raise error
        on_assumed()
        return session or FakeSession()

    monkeypatch.setattr(worker, "scan_session", open_session)
    monkeypatch.setattr(worker, "enabled_regions", lambda _: [REGION, "eu-west-1"])
    scanned = []

    def fake_discover(_session, _account, regions, _reporter=None):
        scanned.append(regions)
        return found or discovery(OPEN_GROUP)

    monkeypatch.setattr(worker, "discover", fake_discover)
    job = start(owner.tenant_id, owner.account_id)
    worker.run_job(worker_engine(), job)
    run = owner.get(f"/cloud-accounts/{owner.account_id}/scans").json()["items"][0]
    return run, owner.get(f"/cloud-accounts/{owner.account_id}").json(), scanned


def test_the_worker_scans_the_chosen_regions_and_records_access(env, monkeypatch):
    _, owner = env
    run, saved, scanned = _run_worker(owner, monkeypatch)
    assert run["status"] == "succeeded"
    assert scanned == [["us-east-1"]]
    assert saved["lastScanAt"] and saved["lastDiscoveryAt"]
    log = {e["action"]: e for e in owner.get("/audit-logs").json()["items"]}
    assert log["aws.role_assumed"]["details"]["sessionName"].startswith("vigil-scan-")
    assert "scan.succeeded" in log


@pytest.mark.parametrize(
    ("kwargs", "status", "alert"),
    [
        ({"error": RoleAccessDenied("AccessDenied")}, "error", "connection_failed"),
        ({"session": FakeSession("999988887777")}, "error", "connection_failed"),
        ({"error": PlatformAwsError("none")}, "connected", "scan_failed"),
        ({"error": RuntimeError("secret detail")}, "connected", "scan_failed"),
    ],
)
def test_worker_failures(env, monkeypatch, kwargs, status, alert):
    _, owner = env
    run, saved, scanned = _run_worker(owner, monkeypatch, **kwargs)
    assert run["status"] == "failed"
    assert "secret detail" not in run["error"]
    assert saved["status"] == status
    assert alert_types(owner) == [alert]
    assert scanned == []


# ---------------------------------------------------------------- assets


def lifecycle(owner):
    items = owner.get("/assets", params={"lifecycle": "all"}).json()["items"]
    return {a["name"]: a["lifecycle"] for a in items}


def test_a_missing_asset_is_deleted_only_if_its_listing_was_complete(env):
    run, owner = env
    run(bucket("one"), bucket("two"))
    assert run(bucket("one"), failed=((BUCKET, "global"),)) == "partial"
    assert lifecycle(owner) == {"one": "active", "two": "active"}
    assert run(bucket("one")) == "succeeded"
    assert lifecycle(owner) == {"one": "active", "two": "deleted"}
    assert owner.get("/assets").json()["total"] == 1
    run(bucket("one"), bucket("two"))
    assert lifecycle(owner)["two"] == "active"


def test_a_deleted_assets_findings_are_resolved(env):
    run, owner = env
    run(OPEN_GROUP)
    run()
    finding = findings(owner)[0]
    assert finding["status"] == "resolved"
    # Deleted, which isn't the same as fixed
    assert finding["history"][-1]["type"] == "resource_removed"


def test_leaving_out_a_region_does_not_claim_anything_was_fixed(env):
    run, owner = env
    run(OPEN_GROUP)
    only_global = Discovery(
        regions=["eu-west-1"],
        scopes=[ScopeResult(BUCKET, "global", True), ScopeResult(IAM_USER, "global", True)],
    )
    scan(owner.tenant_id, owner.account_id, only_global)
    assert lifecycle(owner) == {"sg-1": "not_visible"}
    last = findings(owner)[0]["history"][-1]
    assert last["type"] == "status_changed"
    assert "may still be there" in last["note"]
    assert "finding_resolved" not in alert_types(owner)


def test_last_discovery_only_moves_when_everything_was_listed(env):
    run, owner = env
    path = f"/cloud-accounts/{owner.account_id}"
    run(failed=((SECURITY_GROUP, REGION),))
    saved = owner.get(path).json()
    assert saved["lastScanAt"] and saved["lastDiscoveryAt"] is None
    run()
    assert owner.get(path).json()["lastDiscoveryAt"]


def test_a_scan_that_reads_nothing_fails_and_keeps_existing_data(env):
    run, owner = env
    run(OPEN_GROUP)
    nothing = Discovery(regions=[REGION], scopes=[ScopeResult(BUCKET, "global", False, "Denied")])
    assert scan(owner.tenant_id, owner.account_id, nothing) == "failed"
    assert lifecycle(owner) == {"sg-1": "active"}
    assert findings(owner)[0]["status"] == "open"


# ---------------------------------------------------------------- findings


def test_a_finding_is_updated_resolved_and_reopened(env):
    run, owner = env
    run(OPEN_GROUP)
    run(OPEN_GROUP)
    created = findings(owner)
    assert len(created) == 1
    run(group())
    assert findings(owner)[0]["status"] == "resolved"
    run(OPEN_GROUP)
    reopened = findings(owner)[0]
    assert (reopened["id"], reopened["status"]) == (created[0]["id"], "open")
    assert [e["type"] for e in reopened["history"]] == [
        "detected",
        "resolved_by_scan",
        "detected",
    ]
    assert alert_types(owner) == ["new_finding", "finding_resolved", "new_finding"]


def test_a_finding_has_guidance_evidence_and_no_automatic_fix(env):
    run, owner = env
    run(OPEN_GROUP)
    finding = owner.get(f"/findings/{findings(owner)[0]['id']}").json()
    assert finding["ruleId"] == "aws-sg-ssh-open"
    assert finding["exposure"] == "likely"
    assert finding["complianceRefs"] == ["CIS AWS 5.2"]
    assert finding["evidence"]["publicResources"] == 1
    assert finding["remediation"]["steps"]
    assert finding["remediation"]["automatable"] is False
    assert finding["risk"]["impacts"]


def test_an_unknown_result_never_resolves_a_finding(env):
    run, owner = env
    run(user())
    assert run(user(mfaEnabled=None)) == "partial"
    assert findings(owner)[0]["status"] == "open"


def test_an_outdated_check_result_does_not_survive_a_failed_read(env):
    run, owner = env
    run(user(mfaEnabled=True))
    run(user(mfaEnabled=None))
    controls = {c["controlId"]: c for c in owner.get("/compliance").json()["controls"]}
    assert controls["1.10"]["status"] == "not_assessed"


def suppress(owner, finding_id):
    return owner.request(
        "PATCH",
        f"/findings/{finding_id}/status",
        json={"status": "suppressed", "reason": "accepted_risk", "note": "Test"},
    )


def test_a_suppressed_finding_stays_suppressed_unless_it_gets_worse(env):
    run, owner = env
    blocked = {**OFF, "RestrictPublicBuckets": True}
    run(bucket(publicPolicy=True, effectiveBlock=blocked))
    finding_id = findings(owner)[0]["id"]
    assert suppress(owner, finding_id).json()["status"] == "suppressed"
    run(bucket(publicPolicy=True, effectiveBlock=blocked))
    assert findings(owner)[0]["status"] == "suppressed"
    # Accepted while it was blocked. Now it really is public.
    run(bucket(**PUBLIC_BUCKET))
    reopened = findings(owner)[0]
    assert (reopened["id"], reopened["status"]) == (finding_id, "open")
    assert (reopened["severity"], reopened["exposure"]) == ("critical", "confirmed")
    assert alert_types(owner) == ["new_finding"]


def test_people_cannot_resolve_findings_or_change_resolved_ones(env):
    run, owner = env
    run(OPEN_GROUP)
    path = f"/findings/{findings(owner)[0]['id']}/status"
    assert owner.request("PATCH", path, json={"status": "resolved"}).status_code == 422
    assert owner.request("PATCH", path, json={"status": "suppressed"}).status_code == 422
    run(group())
    assert owner.request("PATCH", path, json={"status": "open"}).status_code == 409


def test_status_changes_show_who_made_them(env):
    run, owner = env
    run(OPEN_GROUP)
    analyst = join(owner, "analyst")
    changed = suppress(analyst, findings(owner)[0]["id"]).json()
    last = changed["history"][-1]
    assert (last["by"], last["reason"], last["note"]) == ("Test analyst", "accepted_risk", "Test")
    actions = [e["action"] for e in owner.get("/audit-logs").json()["items"]]
    assert "finding.status_changed" in actions


def test_many_findings_raise_one_summary_alert(env):
    run, owner = env
    run(*(group(rule("0.0.0.0/0", 22), group_id=f"sg-{i}", public=1) for i in range(25)))
    alerts = owner.get("/alerts").json()["items"]
    assert [a["title"] for a in alerts] == ["25 serious findings in Production"]


# ---------------------------------------------------------------- screens


def test_the_dashboard(env, database):
    run, owner = env
    before = owner.get("/dashboard/summary").json()
    assert before["score"] is None  # not a perfect 100
    assert owner.get("/dashboard/trend").json() == []

    run(OPEN_GROUP, bucket(**PUBLIC_BUCKET), account(), trail())
    after = owner.get("/dashboard/summary").json()
    assert after["openFindings"]["critical"] == 1
    assert after["openFindings"]["high"] == 1
    assert after["score"] == 80  # 100 x 60 / (60 + 10 + 5)
    assert (after["totalAssets"], after["exposedAssets"]) == (4, 2)
    assert (after["connectedAccounts"], after["totalAccounts"]) == (1, 1)
    trend = owner.get("/dashboard/trend").json()
    assert len(trend) == 1
    assert (trend[0]["critical"], trend[0]["high"]) == (1, 1)

    # Days without a scan carry the previous counts forward
    with tenant_transaction(worker_engine(), owner.tenant_id) as db:
        today = db.scalar(text("SELECT current_date"))
        db.add(
            PostureSnapshot(
                tenant_id=owner.tenant_id,
                day=today - timedelta(days=3),
                score=90,
                critical=0,
                high=1,
                medium=0,
                low=0,
                informational=0,
            )
        )
    trend = owner.get("/dashboard/trend").json()
    assert [p["critical"] for p in trend] == [0, 0, 0, 1]
    assert owner.get("/dashboard/summary").json()["scoreDelta"] == -10


def statuses(owner):
    return {c["controlId"]: c["status"] for c in owner.get("/compliance").json()["controls"]}


def test_compliance_only_passes_controls_it_checked(env):
    run, owner = env
    assert set(statuses(owner).values()) == {"manual", "not_assessed"}

    run(OPEN_GROUP, bucket(), user(mfaEnabled=True), account(), trail())
    result = statuses(owner)
    assert len(result) == 62
    assert result["5.2"] == "fail"
    assert result["5.3"] == "pass"
    assert result["2.1.4"] == result["1.10"] == result["3.1"] == "pass"
    assert result["2.3.1"] == "pass"  # listed in full, and there are no databases
    assert result["1.1"] == "manual"
    # No check covers these, so finding nothing proves nothing
    for control in ("1.4", "1.5", "2.2.1", "3.7", "4.1"):
        assert result[control] == "not_assessed"
    assert sum(s == "pass" for s in result.values()) == 6


def test_compliance_has_no_pass_when_data_is_missing(env):
    run, owner = env
    run(bucket(), account(), trail(), failed=((SECURITY_GROUP, REGION),))
    result = statuses(owner)
    assert result["5.2"] == result["5.3"] == "not_assessed"
    assert result["2.1.4"] == "pass"


def test_an_unscanned_account_prevents_a_pass(env):
    run, owner = env
    run(bucket(), account(), trail())
    assert statuses(owner)["2.1.4"] == "pass"
    add_account(owner, "999988887777", name="New")
    assert statuses(owner)["2.1.4"] == "not_assessed"


def test_a_suppressed_finding_is_listed_as_an_exception(env):
    run, owner = env
    run(OPEN_GROUP, account(), trail())
    finding_id = findings(owner)[0]["id"]
    suppress(owner, finding_id)
    controls = {c["controlId"]: c for c in owner.get("/compliance").json()["controls"]}
    assert controls["5.2"]["exceptionFindingIds"] == [finding_id]
    assert controls["5.2"]["failingFindingIds"] == []


def test_alerts_are_marked_read_for_one_person(env):
    run, owner = env
    run(OPEN_GROUP)
    colleague = join(owner, "viewer")
    assert owner.post("/alerts/read", json={"ids": "all"}).status_code == 204
    assert owner.post("/alerts/read", json={"ids": "all"}).status_code == 204
    assert owner.get("/alerts").json()["items"][0]["read"] is True
    assert colleague.get("/alerts").json()["items"][0]["read"] is False


def test_automatic_fixes_are_not_available(env):
    _, owner = env
    assert owner.get("/remediations").json()["total"] == 0
    settings = owner.get("/remediations/settings").json()
    assert settings == {"requireSecondApprover": True, "executionAvailable": False}


def test_pages_cover_everything_once(env):
    run, owner = env
    run(*(bucket(f"bucket-{i}") for i in range(7)))
    seen = []
    for offset in (0, 3, 6):
        page = owner.get("/assets", params={"limit": 3, "offset": offset}).json()
        assert page["total"] == 7
        seen += [a["id"] for a in page["items"]]
    assert len(seen) == len(set(seen)) == 7
    assert owner.get("/assets", params={"limit": 501}).status_code == 422


# ---------------------------------------------------------------- shared files


def test_models_match_the_database(database):
    inspector = inspect(database)
    hidden = {("users", "password_hash")}
    for name, table in Base.metadata.tables.items():
        columns = {c["name"]: c for c in inspector.get_columns(table.name, schema="cspm")}
        expected = {c for c in columns if (table.name, c) not in hidden}
        assert {c.name for c in table.columns} == expected, name
        for column in table.columns:
            assert column.nullable == columns[column.name]["nullable"], (name, column.name)


def test_the_saved_openapi_file_is_up_to_date():
    saved = OPENAPI.read_text(encoding="utf-8")
    assert saved == contract(), "Run: python -m scripts.export_openapi"


def test_the_demo_template_is_up_to_date():
    if not TEMPLATE.exists():
        pytest.skip("the frontend isn't checked out")
    assert TEMPLATE.read_text(encoding="utf-8") == cloudformation_template()


def test_health():
    from fastapi.testclient import TestClient

    from app.main import app

    assert TestClient(app).get("/health").json() == {"status": "ok"}
    assert api_engine().url.username == "cspm_app"
    assert worker_engine().url.username == "cspm_worker"
