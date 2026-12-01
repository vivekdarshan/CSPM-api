"""Checks that a customer's role is usable, safe and has the access we need."""

import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from app.aws.permissions import SCAN_ACTIONS
from app.aws.sessions import (
    AWS_ERRORS,
    AwsSession,
    PlatformAwsError,
    RoleAccessDenied,
    assume_role,
    enabled_regions,
    error_code,
    short_session,
)

CheckStatus = Literal["pass", "fail", "warn", "skipped"]

LABELS = {
    "assume_role": "Assume IAM role",
    "external_id": "External ID required",
    "identity": "Account matches",
    "permissions": "Read-only permissions",
    "regions": "Regions available",
}


@dataclass
class ConnectionTest:
    checks: list[dict[str, Any]] = field(default_factory=list)
    regions: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(c["status"] in ("pass", "warn") for c in self.checks)

    @property
    def failure(self) -> str | None:
        return next((c["detail"] for c in self.checks if c["status"] == "fail"), None)

    def add(self, check_id: str, status: CheckStatus, detail: str) -> None:
        self.checks.append(
            {"id": check_id, "label": LABELS[check_id], "status": status, "detail": detail}
        )

    def skip_rest(self) -> "ConnectionTest":
        done = {c["id"] for c in self.checks}
        for check_id in LABELS:
            if check_id not in done:
                self.add(check_id, "skipped", "Skipped because an earlier check failed.")
        return self


def _refuses(role_arn: str, external_id: str | None) -> bool | None:
    """True if AWS refuses. None if we couldn't tell."""
    try:
        assume_role(role_arn, external_id, "vigil-trust-check")
    except RoleAccessDenied:
        return True
    except AWS_ERRORS:
        return None
    return False  # any credentials returned are dropped here, unused


def _missing_permissions(session: AwsSession, account_id: str) -> list[str]:
    """Make one harmless call per service."""

    def account_block():
        try:
            session.client("s3control").get_public_access_block(AccountId=account_id)
        except AWS_ERRORS as e:
            if error_code(e) != "NoSuchPublicAccessBlockConfiguration":
                raise

    probes: dict[str, Callable[[], Any]] = {
        "ec2:DescribeSecurityGroups": lambda: session.client("ec2").describe_security_groups(
            MaxResults=5
        ),
        "s3:ListAllMyBuckets": lambda: session.client("s3").list_buckets(MaxBuckets=1),
        "s3:GetAccountPublicAccessBlock": account_block,
        "rds:DescribeDBInstances": lambda: session.client("rds").describe_db_instances(
            MaxRecords=20
        ),
        "iam:ListUsers": lambda: session.client("iam").list_users(MaxItems=1),
        "cloudtrail:DescribeTrails": lambda: session.client("cloudtrail").describe_trails(),
    }
    missing = []
    for action, probe in probes.items():
        try:
            probe()
        except AWS_ERRORS as e:
            missing.append(f"{action} ({error_code(e)})")
    return missing


def check_connection(
    account_id: str, role_arn: str, external_id: str, selected_regions: list[str] | None
) -> ConnectionTest:
    """selected_regions=None means every enabled region.

    Raises PlatformAwsError if the fault is ours, not the customer's.
    """
    result = ConnectionTest()
    role_name = role_arn.rsplit("/", 1)[-1]

    try:
        credentials = assume_role(role_arn, external_id, "vigil-connection-test")
    except RoleAccessDenied:
        result.add(
            "assume_role",
            "fail",
            f"AWS refused access to {role_name}. Check that the role exists, and that its trust"
            " policy has the right account ID and external ID. New roles can take a minute to"
            " become available.",
        )
        return result.skip_rest()
    except PlatformAwsError:
        raise
    except AWS_ERRORS as e:
        result.add("assume_role", "fail", f"AWS returned an error: {error_code(e)}. Try again.")
        return result.skip_rest()
    result.add("assume_role", "pass", f"Assumed {role_name} using the external ID.")

    # A role that works without our external ID could be reached through
    # another customer's connection (the "confused deputy" problem)
    without = _refuses(role_arn, None)
    with_wrong = _refuses(role_arn, f"vigil-{secrets.token_hex(16)}")
    if without is False or with_wrong is False:
        result.add(
            "external_id",
            "fail",
            "The role can be assumed without the right external ID. Add the sts:ExternalId"
            " condition to its trust policy.",
        )
        return result.skip_rest()
    if without is None or with_wrong is None:
        result.add(
            "external_id", "fail", "Couldn't confirm that the external ID is required. Try again."
        )
        return result.skip_rest()
    result.add("external_id", "pass", "The role refuses a missing external ID and a wrong one.")

    session = short_session(credentials)
    try:
        actual = session.client("sts").get_caller_identity()["Account"]
    except AWS_ERRORS as e:
        result.add("identity", "fail", f"Couldn't confirm the account: {error_code(e)}.")
        return result.skip_rest()
    if actual != account_id:
        result.add("identity", "fail", f"The role belongs to account {actual}, not {account_id}.")
        return result.skip_rest()
    result.add("identity", "pass", f"The role belongs to account {account_id}.")

    missing = _missing_permissions(session, account_id)
    if missing:
        result.add(
            "permissions",
            "fail",
            f"These calls failed: {', '.join(missing)}. Update the role using the latest template.",
        )
        return result.skip_rest()
    result.add(
        "permissions",
        "pass",
        f"Every service can be read. Each session is limited to {len(SCAN_ACTIONS)} read-only"
        " actions, even if the role allows more.",
    )

    try:
        enabled = enabled_regions(session)
    except AWS_ERRORS as e:
        result.add("regions", "fail", f"Couldn't list the account's regions: {error_code(e)}.")
        return result
    if selected_regions is None:
        result.regions = enabled
        result.add("regions", "pass", f"All {len(enabled)} enabled regions will be scanned.")
        return result
    result.regions = [r for r in selected_regions if r in enabled]
    disabled = [r for r in selected_regions if r not in enabled]
    if not result.regions:
        result.add("regions", "fail", "None of the selected regions are enabled in this account.")
    elif disabled:
        result.add(
            "regions",
            "warn",
            f"Not enabled in this account, so they won't be scanned: {', '.join(disabled)}.",
        )
    else:
        result.add("regions", "pass", f"All {len(result.regions)} selected regions are enabled.")
    return result
