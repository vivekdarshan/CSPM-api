"""Connecting accounts, and discovery against simulated AWS (moto)."""

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import boto3
import pytest
from botocore.awsrequest import AWSResponse
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient
from moto import mock_aws
from moto.core.botocore_stubber import MockRawResponse
from sqlalchemy import text

from app.aws import connection, sessions
from app.aws.permissions import SCAN_ACTIONS, SESSION_POLICY, cloudformation_template
from app.aws.sessions import PlatformAwsError, RoleAccessDenied
from app.config import get_settings
from app.main import app
from app.scanning.collectors import ec2 as ec2_collector
from app.scanning.discovery import discover
from app.scanning.engine import evaluate
from app.scanning.types import (
    BUCKET,
    IAM_USER,
    INSTANCE,
    SECURITY_GROUP,
    TRAIL,
    VOLUME,
)
from tests.conftest import add_account

ACCOUNT_ID = "123456789012"  # moto's account
ROLE = f"arn:aws:iam::{ACCOUNT_ID}:role/VigilSecurityAudit"
SECRET = "FAKE-SECRET-never-stored"
TOKEN = "FAKE-TOKEN-never-stored"
CREDENTIALS = {
    "AccessKeyId": "ASIAFAKEKEYNEVERSTORED",
    "SecretAccessKey": SECRET,
    "SessionToken": TOKEN,
    "Expiration": datetime.now(UTC) + timedelta(minutes=30),
}


class FakeTrust:
    """Stands in for AWS checking the role's trust policy. moto doesn't."""

    def __init__(self, requires_external_id: bool = True):
        self.requires_external_id = requires_external_id
        self.expected: str | None = None
        self.calls: list[str | None] = []

    def __call__(self, role_arn, external_id, session_name, *args, **kwargs):
        self.calls.append(external_id)
        if self.requires_external_id and external_id != self.expected:
            raise RoleAccessDenied("AccessDenied")
        return CREDENTIALS


@pytest.fixture
def trust(monkeypatch):
    fake = FakeTrust()
    monkeypatch.setattr(connection, "assume_role", fake)
    return fake


@pytest.fixture
def aws():
    with mock_aws():
        yield sessions.AwsSession(boto3.session.Session(), sessions.SCAN_CONFIG)


def connect(member, setup, **changes):
    body = {
        "setupId": setup["setupId"],
        "name": "Production",
        "accountId": ACCOUNT_ID,
        "environment": "production",
        "roleArn": ROLE,
        "scanAllRegions": True,
        **changes,
    }
    return member.post("/cloud-accounts/aws", json=body)


# ---------------------------------------------------------------- permissions


def test_only_read_actions_are_requested():
    assert all(
        action.split(":")[1].startswith(("Describe", "Get", "List")) for action in SCAN_ACTIONS
    )
    # None of these can read the data inside a resource
    content = {"s3:GetObject", "iam:GetAccountAuthorizationDetails", "s3:ListBucket"}
    assert not content & set(SCAN_ACTIONS)
    assert "*" not in "".join(SCAN_ACTIONS)


def test_the_template_and_session_policy_allow_the_same_actions():
    template = cloudformation_template()
    listed = [
        line.strip(" -")
        for line in template.splitlines()
        if line.startswith("                  - ")
    ]
    assert tuple(listed) == SCAN_ACTIONS
    assert "ManagedPolicyArns" not in template
    assert "sts:ExternalId: !Ref ExternalId" in template
    policy = json.loads(SESSION_POLICY)
    assert tuple(policy["Statement"][0]["Action"]) == SCAN_ACTIONS
    assert len(SESSION_POLICY) <= 2048  # the AWS limit


def test_anyone_can_download_the_template():
    response = TestClient(app).get("/api/v1/cloud-accounts/aws/template")
    assert response.status_code == 200
    assert response.text == cloudformation_template()


def test_assume_role_sends_the_external_id_session_policy_and_duration(monkeypatch):
    sent = {}

    class Sts:
        def assume_role(self, **params):
            sent.update(params)
            return {"Credentials": CREDENTIALS}

    monkeypatch.setattr(sessions, "_sts", lambda config: Sts())
    sessions.assume_role(ROLE, "vigil-abc", "test")
    assert sent["ExternalId"] == "vigil-abc"
    assert sent["Policy"] == SESSION_POLICY
    assert sent["DurationSeconds"] == 900


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("AccessDenied", RoleAccessDenied),
        ("InvalidClientTokenId", PlatformAwsError),
        ("Throttling", ClientError),
    ],
)
def test_sts_errors_are_blamed_on_the_right_side(monkeypatch, code, expected):
    class Sts:
        def assume_role(self, **_):
            raise ClientError({"Error": {"Code": code}}, "AssumeRole")

    monkeypatch.setattr(sessions, "_sts", lambda config: Sts())
    with pytest.raises(expected):
        sessions.assume_role(ROLE, "x", "test")


def test_a_long_scan_renews_its_session_and_records_it(monkeypatch):
    durations, recorded = [], []

    def assume(role, external_id, name, duration, config):
        durations.append(duration)
        return CREDENTIALS

    monkeypatch.setattr(sessions, "assume_role", assume)
    session = sessions.scan_session(ROLE, "x", "scan", lambda: recorded.append(1))
    assert (durations, len(recorded)) == ([1800], 1)
    credentials = session._session.get_credentials()
    credentials._expiry_time = datetime.now(UTC) + timedelta(minutes=1)
    credentials.get_frozen_credentials()
    assert (durations, len(recorded)) == ([1800, 1800], 2)


# ---------------------------------------------------------------- connecting


def test_connecting_an_account(owner, trust, aws, database):
    setup = owner.post("/cloud-accounts/aws/setup").json()
    trust.expected = setup["trustExternalId"]
    body = connect(owner, setup).json()

    assert body["ok"], body["checks"]
    assert [c["status"] for c in body["checks"]] == ["pass"] * 5
    account = body["account"]
    assert account["status"] == "connected"
    assert account["connection"]["trustExternalId"] == setup["trustExternalId"]
    assert len(account["regions"]) > 5
    # The right ID, none at all, then a wrong one
    assert trust.calls[0] == setup["trustExternalId"]
    assert trust.calls[1] is None
    assert trust.calls[2] not in (None, setup["trustExternalId"])

    actions = [e["action"] for e in owner.get("/audit-logs").json()["items"]]
    for action in ("setup_started", "connection_tested", "connected"):
        assert f"cloud_account.{action}" in actions

    # Temporary credentials must not be stored in any table
    with database.connect() as db:
        tables = db.scalars(text("SELECT tablename FROM pg_tables WHERE schemaname = 'cspm'")).all()
        for table in tables:
            dump = str(db.execute(text(f"SELECT t::text FROM cspm.{table} t")).all())
            for secret in (SECRET, TOKEN, CREDENTIALS["AccessKeyId"]):
                assert secret not in dump, table


def test_every_setup_gets_a_different_external_id(owner):
    ids = {owner.post("/cloud-accounts/aws/setup").json()["trustExternalId"] for _ in range(5)}
    assert len(ids) == 5


def test_a_role_that_does_not_need_the_external_id_is_rejected(owner, aws, monkeypatch):
    monkeypatch.setattr(connection, "assume_role", FakeTrust(requires_external_id=False))
    body = connect(owner, owner.post("/cloud-accounts/aws/setup").json()).json()
    assert not body["ok"]
    assert body["account"] is None
    failed = [c["id"] for c in body["checks"] if c["status"] == "fail"]
    assert failed == ["external_id"]
    assert owner.get("/cloud-accounts").json()["total"] == 0


def test_a_refused_role_saves_nothing_and_can_be_retried(owner, trust, aws):
    setup = owner.post("/cloud-accounts/aws/setup").json()
    body = connect(owner, setup).json()
    assert not body["ok"]
    assert [c["status"] for c in body["checks"]] == ["fail", *["skipped"] * 4]
    assert owner.get("/cloud-accounts").json()["total"] == 0
    trust.expected = setup["trustExternalId"]
    assert connect(owner, setup).json()["ok"]


def test_a_setup_works_once_and_only_for_its_own_tenant(owner, other_owner, trust, aws):
    setup = owner.post("/cloud-accounts/aws/setup").json()
    trust.expected = setup["trustExternalId"]
    assert connect(other_owner, setup).status_code == 409
    assert connect(owner, setup).json()["ok"]
    again = connect(
        owner,
        setup,
        accountId="999988887777",
        roleArn="arn:aws:iam::999988887777:role/VigilSecurityAudit",
    )
    assert again.status_code == 409
    assert again.json()["code"] == "setup_expired"


def test_an_expired_setup_is_rejected(owner, trust, database):
    setup = owner.post("/cloud-accounts/aws/setup").json()
    with database.connect() as db:
        db.execute(
            text("UPDATE cspm.aws_connection_setups SET expires_at = now() WHERE id = :id"),
            {"id": setup["setupId"]},
        )
    assert connect(owner, setup).status_code == 409
    assert trust.calls == []


@pytest.mark.parametrize(
    "changes",
    [
        {"roleArn": "arn:aws:iam::999988887777:role/Other"},
        {"roleArn": "not an arn"},
        {"roleArn": f"{ROLE}\nextra"},
        {"accountId": "123"},
        {"scanAllRegions": False, "regions": []},
        {"scanAllRegions": False, "regions": ["http://evil"]},
        {"trustExternalId": "chosen-by-the-caller"},
    ],
)
def test_bad_input_is_rejected_before_calling_aws(owner, trust, changes):
    setup = owner.post("/cloud-accounts/aws/setup").json()
    assert connect(owner, setup, **changes).status_code == 422
    assert trust.calls == []


def test_an_account_can_only_be_connected_once_per_tenant(owner, other_owner, trust, aws):
    add_account(owner)
    setup = owner.post("/cloud-accounts/aws/setup").json()
    assert connect(owner, setup).json()["code"] == "already_connected"
    # Another tenant can connect it, and can't tell that anyone else has
    theirs = other_owner.post("/cloud-accounts/aws/setup").json()
    trust.expected = theirs["trustExternalId"]
    assert connect(other_owner, theirs).json()["ok"]


def test_disabled_regions_are_reported(owner, trust, aws):
    setup = owner.post("/cloud-accounts/aws/setup").json()
    trust.expected = setup["trustExternalId"]
    regions = ["us-east-1", "xx-fake-1"]
    body = connect(owner, setup, scanAllRegions=False, regions=regions).json()
    assert body["ok"]
    assert body["checks"][-1]["status"] == "warn"
    assert "xx-fake-1" in body["checks"][-1]["detail"]


def test_a_failing_connection_raises_one_alert(owner, trust, aws):
    account_id = add_account(owner)
    for _ in range(2):
        assert not owner.post(f"/cloud-accounts/{account_id}/test-connection").json()["ok"]
    assert owner.get(f"/cloud-accounts/{account_id}").json()["status"] == "error"
    assert owner.post(f"/cloud-accounts/{account_id}/scans").status_code == 409
    alerts = owner.get("/alerts").json()["items"]
    assert [a["type"] for a in alerts] == ["connection_failed"]


def test_problems_with_our_credentials_do_not_blame_the_customer(owner, monkeypatch):
    def broken(*args, **kwargs):
        raise PlatformAwsError("none")

    monkeypatch.setattr(connection, "assume_role", broken)
    account_id = add_account(owner)
    assert owner.post(f"/cloud-accounts/{account_id}/test-connection").status_code == 503
    assert owner.get(f"/cloud-accounts/{account_id}").json()["status"] == "connected"


def test_connecting_is_off_until_it_is_configured(owner, monkeypatch):
    monkeypatch.setattr(get_settings(), "aws_principal_account_id", "")
    response = owner.post("/cloud-accounts/aws/setup")
    assert response.status_code == 503
    assert response.json()["code"] == "aws_not_configured"


# ---------------------------------------------------------------- discovery


def by_type(found, resource_type):
    return {a.name: a.configuration for a in found.of_type(resource_type)}


def test_discovery_reads_resources_and_the_checks_run_on_them(aws):
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="private")
    s3.put_public_access_block(
        Bucket="private",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_versioning(Bucket="private", VersioningConfiguration={"Status": "Enabled"})
    s3.create_bucket(
        Bucket="elsewhere",
        CreateBucketConfiguration={"LocationConstraint": "eu-west-2"},
    )
    iam = boto3.client("iam")
    iam.create_user(UserName="console-user")
    iam.create_login_profile(UserName="console-user", Password="Testing-password-1")
    iam.create_user(UserName="key-user")
    iam.create_access_key(UserName="key-user")
    ec2 = boto3.client("ec2", region_name="eu-west-1")
    open_group = ec2.create_security_group(GroupName="open", Description="Open")["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=open_group, IpProtocol="tcp", FromPort=22, ToPort=22, CidrIp="0.0.0.0/0"
    )
    ec2.create_volume(AvailabilityZone="eu-west-1a", Size=8, Encrypted=False)

    found = discover(aws, ACCOUNT_ID, ["us-east-1", "eu-west-1"])

    assert [s for s in found.scopes if not s.complete] == []
    buckets = {a.name: a for a in found.of_type(BUCKET)}
    assert buckets["private"].configuration["blockPublicAccess"] is True
    assert buckets["private"].configuration["versioning"] is True
    assert buckets["elsewhere"].region == "eu-west-2"  # outside the scanned regions
    users = by_type(found, IAM_USER)
    assert users["console-user"]["consoleAccess"] is True
    assert users["key-user"]["consoleAccess"] is False
    assert len(users["key-user"]["accessKeys"]) == 1
    assert len(found.of_type(VOLUME)) == 1

    results = {(a.name, r.id): res for a, r, res in evaluate(found)}
    assert results["open", "aws-sg-ssh-open"].status == "fail"
    assert results["console-user", "aws-iam-user-mfa"].status == "fail"
    assert results["key-user", "aws-iam-user-mfa"].status == "not_applicable"
    assert results[f"AWS account {ACCOUNT_ID}", "aws-cloudtrail-logging"].status == "fail"


def test_discovery_reads_every_page(aws):
    """moto returns everything on one page, so return two pages ourselves."""
    ec2 = aws.client("ec2", "us-east-1")
    markers = []

    def volume_page(params, **_):
        marker = params["body"].get("NextToken")
        markers.append(marker)
        number = 2 if marker else 1
        volume = {"VolumeId": f"vol-{number}", "Size": 8, "VolumeType": "gp3", "Encrypted": True}
        page = {"Volumes": [volume], "ResponseMetadata": {"HTTPStatusCode": 200}}
        if number == 1:
            page["NextToken"] = "page-2"
        return SimpleNamespace(status_code=200), page

    ec2.meta.events.register("before-call.ec2.DescribeVolumes", volume_page)
    found = discover(aws, ACCOUNT_ID, ["us-east-1"])
    assert set(by_type(found, VOLUME)) == {"vol-1", "vol-2"}
    assert markers == [None, "page-2"]


def test_throttled_calls_are_retried(aws):
    """Throttled twice, then AWS accepts the call."""
    boto3.client("ec2", region_name="us-east-1").create_volume(
        AvailabilityZone="us-east-1a", Size=8
    )
    ec2 = aws.client("ec2", "us-east-1")
    attempts = []

    def throttle(request, **_):
        attempts.append(1)
        if len(attempts) > 2:
            return None
        body = (
            b"<Response><Errors><Error><Code>RequestLimitExceeded</Code>"
            b"<Message>Slow down</Message></Error></Errors></Response>"
        )
        return AWSResponse(request.url, 503, {}, MockRawResponse(body))

    ec2.meta.events.register_first("before-send.ec2.DescribeVolumes", throttle)
    found = discover(aws, ACCOUNT_ID, ["us-east-1"])
    assert len(attempts) == 3
    assert found.is_complete(VOLUME, "us-east-1")
    assert len(found.of_type(VOLUME)) == 1


def test_a_failure_in_one_region_does_not_stop_the_others(aws, monkeypatch):
    from app.scanning import discovery as module

    def instances(session, region):
        if region == "eu-west-1":
            raise ClientError({"Error": {"Code": "UnauthorizedOperation"}}, "DescribeInstances")
        yield from ec2_collector.instances(session, region)

    monkeypatch.setitem(module.REGIONAL, INSTANCE, instances)
    found = discover(aws, ACCOUNT_ID, ["us-east-1", "eu-west-1"])
    failed = [(s.resource_type, s.region, s.error) for s in found.scopes if not s.complete]
    assert failed == [(INSTANCE, "eu-west-1", "UnauthorizedOperation")]
    assert found.is_complete(SECURITY_GROUP, "eu-west-1")
    assert found.is_complete(TRAIL, "global")
    assert found.problems >= 1


def test_an_unreadable_setting_is_unknown_not_off(aws):
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="locked")

    def deny(**_):
        raise ClientError({"Error": {"Code": "AccessDenied"}}, "GetBucketVersioning")

    aws.client("s3", "us-east-1").meta.events.register("before-call.s3.GetBucketVersioning", deny)
    found = discover(aws, ACCOUNT_ID, ["us-east-1"])
    config = by_type(found, BUCKET)["locked"]
    assert config["versioning"] is None
    assert "versioning: AccessDenied" in config["readErrors"]
    results = {(a.name, r.id): res for a, r, res in evaluate(found)}
    assert results["locked", "aws-s3-versioning"].status == "unknown"


def test_a_group_is_public_when_a_network_interface_has_a_public_address(aws):
    ec2 = boto3.client("ec2", region_name="us-east-1")
    group_id = ec2.create_security_group(GroupName="web", Description="Web")["GroupId"]
    subnet = ec2.describe_subnets()["Subnets"][0]["SubnetId"]
    interface = ec2.create_network_interface(SubnetId=subnet, Groups=[group_id])
    interface_id = interface["NetworkInterface"]["NetworkInterfaceId"]

    def counts():
        found = discover(aws, ACCOUNT_ID, ["us-east-1"])
        config = by_type(found, SECURITY_GROUP)["web"]
        return config["attachedResources"], config["publicResources"]

    assert counts() == (1, 0)
    address = ec2.allocate_address(Domain="vpc")["AllocationId"]
    ec2.associate_address(AllocationId=address, NetworkInterfaceId=interface_id)
    assert counts() == (1, 1)
