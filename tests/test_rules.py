"""Each check, including the difference between exposed and possibly exposed."""

import pytest

from app.scanning.collectors.other import management_events
from app.scanning.engine import asset_exposure, evaluate
from app.scanning.rules import RULES
from app.scanning.rules import evaluate as ev
from app.scanning.types import TRAIL, Result
from tests.helpers import (
    OFF,
    ON,
    account,
    bucket,
    database,
    discovery,
    group,
    rule,
    trail,
    user,
    volume,
)

NO_ORG = {"member": False, "blockPublicAccess": False, "errors": []}
IN_ORG = {"member": True, "blockPublicAccess": False, "errors": []}
ORG_UNREADABLE = {"member": None, "blockPublicAccess": None, "errors": ["x: AccessDenied"]}
EMPTY = discovery()


def outcome(result: Result):
    return (result.status, result.severity if result.status == "fail" else None, result.exposure)


def test_there_are_ten_checks():
    assert len(RULES) == 10
    assert len({r.id for r in RULES}) == 10
    assert all(r.fix_steps and r.fix_summary and r.why_it_matters for r in RULES)


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        # Really public, with nothing in the way
        (
            {"publicPolicy": True, "effectiveBlock": OFF, "organization": NO_ORG},
            ("fail", "critical", "confirmed"),
        ),
        (
            {
                "publicAcl": True,
                "aclsDisabled": False,
                "effectiveBlock": OFF,
                "organization": NO_ORG,
            },
            ("fail", "critical", "confirmed"),
        ),
        # Public as far as we can read, but the organisation might block it
        (
            {"publicPolicy": True, "effectiveBlock": OFF, "organization": IN_ORG},
            ("fail", "critical", "likely"),
        ),
        (
            {"publicPolicy": True, "effectiveBlock": OFF, "organization": ORG_UNREADABLE},
            ("fail", "critical", "likely"),
        ),
        # A public policy that Block Public Access stops
        (
            {"publicPolicy": True, "effectiveBlock": {**OFF, "RestrictPublicBuckets": True}},
            ("fail", "medium", "potential"),
        ),
        # BlockPublicPolicy only stops NEW policies, so this one still works
        (
            {"publicPolicy": True, "effectiveBlock": {**OFF, "BlockPublicPolicy": True}},
            ("fail", "critical", "confirmed"),
        ),
        # A public ACL that has no effect, because ACLs are disabled or ignored
        (
            {"publicAcl": True, "aclsDisabled": True, "effectiveBlock": OFF},
            ("fail", "medium", "potential"),
        ),
        (
            {
                "publicAcl": True,
                "aclsDisabled": False,
                "effectiveBlock": {**OFF, "IgnorePublicAcls": True},
            },
            ("fail", "medium", "potential"),
        ),
        # Not public, but nothing would stop it becoming public
        ({"effectiveBlock": OFF}, ("fail", "low", "potential")),
        # Fully blocked, whatever the policy says
        ({"effectiveBlock": ON, "publicPolicy": True}, ("pass", None, "none")),
        ({"effectiveBlock": ON, "publicPolicy": None}, ("pass", None, "none")),
        # Something that matters couldn't be read
        ({"effectiveBlock": OFF, "publicPolicy": None}, ("unknown", None, "unknown")),
        (
            {
                "publicPolicy": True,
                "effectiveBlock": {**ON, "RestrictPublicBuckets": None},
            },
            ("unknown", None, "unknown"),
        ),
        # One way in is definitely open, so the unreadable one doesn't matter
        (
            {
                "publicPolicy": True,
                "publicAcl": None,
                "aclsDisabled": None,
                "effectiveBlock": OFF,
            },
            ("fail", "critical", "confirmed"),
        ),
    ],
)
def test_s3_public_access(config, expected):
    result = ev.s3_public_access(bucket(**config), EMPTY)
    assert outcome(result) == expected
    expected_control = {"pass": "pass", "fail": "fail", "unknown": "unknown"}[expected[0]]
    assert result.controls == {"2.1.4": expected_control}


@pytest.mark.parametrize(
    ("rules", "status", "controls"),
    [
        ([rule("0.0.0.0/0", 22)], "fail", {"5.2": "fail", "5.3": "pass"}),
        ([rule("::/0", 22)], "fail", {"5.2": "pass", "5.3": "fail"}),
        ([rule("0.0.0.0/0", 0, 65535)], "fail", {"5.2": "fail", "5.3": "pass"}),
        ([rule("0.0.0.0/0", None, protocol="all")], "fail", {"5.2": "fail", "5.3": "pass"}),
        # The internet split in half
        (
            [rule("0.0.0.0/1", 22), rule("128.0.0.0/1", 22)],
            "fail",
            {"5.2": "fail", "5.3": "pass"},
        ),
        # A prefix list that contains the whole internet
        (
            [rule("pl-1", 22, cidrs=["0.0.0.0/0"])],
            "fail",
            {"5.2": "fail", "5.3": "pass"},
        ),
        ([rule("pl-1", 22, cidrs=None)], "unknown", {"5.2": "unknown", "5.3": "unknown"}),
        ([rule("0.0.0.0/1", 22)], "pass", {"5.2": "pass", "5.3": "pass"}),
        ([rule("10.0.0.0/8", 22)], "pass", {"5.2": "pass", "5.3": "pass"}),
        ([rule("sg-2", 22, cidrs=[])], "pass", {"5.2": "pass", "5.3": "pass"}),
        ([rule("0.0.0.0/0", 443)], "pass", {"5.2": "pass", "5.3": "pass"}),
        ([rule("0.0.0.0/0", 22, protocol="udp")], "pass", {"5.2": "pass", "5.3": "pass"}),
        ([], "pass", {"5.2": "pass", "5.3": "pass"}),
    ],
)
def test_ssh_rules(rules, status, controls):
    result = ev.sg_ssh(group(*rules), EMPTY)
    assert (result.status, result.controls) == (status, controls)


@pytest.mark.parametrize(
    ("attached", "public", "severity", "exposure"),
    [
        (3, 1, "high", "likely"),
        (3, 0, "medium", "potential"),
        (0, 0, "low", "potential"),
        (None, None, "high", "unknown"),
    ],
)
def test_an_open_port_is_rated_by_what_uses_it(attached, public, severity, exposure):
    open_group = group(rule("0.0.0.0/0", 3389), attached=attached, public=public)
    result = ev.sg_rdp(open_group, EMPTY)
    assert outcome(result) == ("fail", severity, exposure)


def test_rdp_also_uses_udp():
    assert ev.sg_rdp(group(rule("0.0.0.0/0", 3389, protocol="udp")), EMPTY).status == "fail"


def test_a_fix_command_is_only_given_when_it_matches_exactly():
    exact = ev.sg_ssh(group(rule("0.0.0.0/0", 22)), EMPTY)
    assert "--port 22 --cidr 0.0.0.0/0" in exact.cli
    # Removing port 22 from a range isn't possible, so AWS would reject it
    assert ev.sg_ssh(group(rule("0.0.0.0/0", 0, 65535)), EMPTY).cli is None
    two = group(rule("0.0.0.0/0", 22), rule("::/0", 22))
    assert ev.sg_ssh(two, EMPTY).cli is None


@pytest.mark.parametrize(
    ("config", "groups", "expected"),
    [
        ({}, [group(rule("0.0.0.0/0", 5432))], ("fail", "critical", "likely")),
        ({}, [group(rule("10.0.0.0/8", 5432))], ("fail", "medium", "potential")),
        ({}, [group(rule("0.0.0.0/0", 443))], ("fail", "medium", "potential")),
        ({}, [], ("fail", "high", "unknown")),
        ({"port": None}, [group()], ("fail", "high", "unknown")),
        (
            {"publiclyAccessible": False},
            [group(rule("0.0.0.0/0", 5432))],
            ("pass", None, "none"),
        ),
        ({"publiclyAccessible": None}, [], ("unknown", None, "unknown")),
    ],
)
def test_rds_public_access_considers_security_groups(config, groups, expected):
    db = database(**config)
    assert outcome(ev.rds_public(db, discovery(db, *groups))) == expected


@pytest.mark.parametrize(
    ("config", "status"),
    [
        ({"consoleAccess": True, "mfaEnabled": False}, "fail"),
        ({"consoleAccess": True, "mfaEnabled": True}, "pass"),
        # Only has access keys, so there's no sign-in for MFA to protect
        ({"consoleAccess": False, "mfaEnabled": False}, "not_applicable"),
        ({"consoleAccess": None, "mfaEnabled": False}, "unknown"),
        ({"consoleAccess": True, "mfaEnabled": None}, "unknown"),
        ({"consoleAccess": None, "mfaEnabled": True}, "pass"),
    ],
)
def test_mfa_only_matters_for_people_who_can_sign_in(config, status):
    assert ev.iam_user_mfa(user(**config), EMPTY).status == status


@pytest.mark.parametrize("value", [True, False, None])
def test_simple_settings(value):
    status = {True: "pass", False: "fail", None: "unknown"}[value]
    assert ev.s3_versioning(bucket(versioning=value), EMPTY).status == status
    assert ev.ebs_encryption(volume(value), EMPTY).status == status
    assert ev.rds_encryption(database(storageEncrypted=value), EMPTY).status == status


@pytest.mark.parametrize(
    ("value", "status"),
    [("SSE-S3", "pass"), ("SSE-KMS", "pass"), ("none", "fail"), (None, "unknown")],
)
def test_s3_encryption(value, status):
    assert ev.s3_encryption(bucket(encryption=value), EMPTY).status == status


@pytest.mark.parametrize(
    ("trails", "failed", "status"),
    [
        ([trail()], (), "pass"),
        ([trail("bad", isLogging=False), trail("good")], (), "pass"),
        ([], (), "fail"),
        ([trail(multiRegion=False)], (), "fail"),
        ([trail(isLogging=False)], (), "fail"),
        ([trail(deliveryError="AccessDenied")], (), "fail"),
        ([trail(managementEvents="write_only")], (), "fail"),
        ([trail(isLogging=None)], (), "unknown"),
        # Unreadable, but a single-region trail can't pass anyway
        ([trail(isLogging=None, multiRegion=False)], (), "fail"),
        # Trails couldn't be listed, so none found doesn't mean none exist
        ([], ((TRAIL, "global"),), "unknown"),
        ([trail()], ((TRAIL, "global"),), "pass"),
    ],
)
def test_cloudtrail(trails, failed, status):
    result = ev.cloudtrail_logging(account(), discovery(account(), *trails, failed=failed))
    assert result.status == status
    assert result.controls == {"3.1": status}


def _advanced(*fields):
    return {"AdvancedEventSelectors": [{"FieldSelectors": list(fields)}]}


MANAGEMENT = {"Field": "eventCategory", "Equals": ["Management"]}


@pytest.mark.parametrize(
    ("selectors", "expected"),
    [
        ({"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]}, "all"),
        (
            {"EventSelectors": [{"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True}]},
            "write_only",
        ),
        ({"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": False}]}, "none"),
        (_advanced(MANAGEMENT), "all"),
        (_advanced(MANAGEMENT, {"Field": "readOnly", "Equals": ["false"]}), "write_only"),
        (
            _advanced(MANAGEMENT, {"Field": "eventSource", "NotEquals": ["kms.amazonaws.com"]}),
            "all",
        ),
        (
            _advanced(MANAGEMENT, {"Field": "eventSource", "Equals": ["kms.amazonaws.com"]}),
            "none",
        ),
        (_advanced({"Field": "eventCategory", "Equals": ["Data"]}), "none"),
    ],
)
def test_management_event_selectors(selectors, expected):
    assert management_events(selectors) == expected


def test_a_crash_in_a_rule_counts_as_unknown():
    broken = bucket()
    del broken.configuration["effectiveBlock"]
    results = {r.id: res for _, r, res in evaluate(discovery(broken))}
    assert results["aws-s3-public-access"].status == "unknown"
    assert results["aws-s3-public-access"].controls == {"2.1.4": "unknown"}
    assert results["aws-s3-versioning"].status == "pass"


def test_the_same_data_always_gives_the_same_result():
    found = discovery(
        bucket(effectiveBlock=OFF), group(rule("0.0.0.0/0", 22)), database(), account(), user()
    )
    assert [r for _, _, r in evaluate(found)] == [r for _, _, r in evaluate(found)]


@pytest.mark.parametrize(
    ("exposures", "expected"),
    [
        ([], "none"),
        (["none", "potential"], "potential"),
        (["potential", "confirmed"], "confirmed"),
        (["none", "unknown"], "unknown"),
        (["potential", "unknown"], "unknown"),
        (["likely", "unknown"], "likely"),
    ],
)
def test_an_assets_exposure_is_its_worst(exposures, expected):
    assert asset_exposure([Result("pass", "", exposure=e) for e in exposures]) == expected
