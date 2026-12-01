"""RDS instances, IAM users and roles, CloudTrail trails and the account itself."""

from collections.abc import Iterator
from typing import Any

from app.aws.sessions import AwsSession
from app.scanning.collectors.common import Reader, iso, pages, tags_to_dict
from app.scanning.types import (
    ACCOUNT,
    DB_INSTANCE,
    IAM_ROLE,
    IAM_USER,
    TRAIL,
    DiscoveredAsset,
)


def db_instances(session: AwsSession, region: str) -> Iterator[DiscoveredAsset]:
    rds = session.client("rds", region)
    for d in pages(rds, "describe_db_instances", "DBInstances"):
        yield DiscoveredAsset(
            category="database",
            resource_type=DB_INSTANCE,
            resource_id=d["DBInstanceArn"],
            name=d["DBInstanceIdentifier"],
            region=region,
            scope_region=region,
            tags=tags_to_dict(d.get("TagList")),
            configuration={
                "kind": "rds_instance",
                "engine": f"{d['Engine']} {d.get('EngineVersion', '')}".strip(),
                "instanceClass": d["DBInstanceClass"],
                "publiclyAccessible": d.get("PubliclyAccessible"),
                "storageEncrypted": d.get("StorageEncrypted"),
                "multiAz": d.get("MultiAZ"),
                "backupRetentionDays": d.get("BackupRetentionPeriod", 0),
                "deletionProtection": d.get("DeletionProtection"),
                "port": d.get("Endpoint", {}).get("Port"),
                "securityGroupIds": [
                    g["VpcSecurityGroupId"] for g in d.get("VpcSecurityGroups", [])
                ],
            },
        )


def iam_users(session: AwsSession, _account_id: str) -> Iterator[DiscoveredAsset]:
    iam = session.client("iam")
    for u in pages(iam, "list_users", "Users"):
        name = u["UserName"]
        reader = Reader()

        def listed(operation: str, key: str, name: str = name) -> list[Any]:
            return list(pages(iam, operation, key, UserName=name))

        console = reader.read(
            "console access",
            lambda name=name: bool(iam.get_login_profile(UserName=name)),
            absent={"NoSuchEntity": False},
        )
        # Includes authenticator apps, security keys and passkeys
        mfa = reader.read(
            "MFA devices", lambda listed=listed: bool(listed("list_mfa_devices", "MFADevices"))
        )
        keys = reader.read(
            "access keys", lambda listed=listed: listed("list_access_keys", "AccessKeyMetadata")
        )
        access_keys = []
        for key in keys or []:
            key_id = key["AccessKeyId"]
            used = reader.read(
                "access key last used",
                lambda key_id=key_id: iam.get_access_key_last_used(AccessKeyId=key_id).get(
                    "AccessKeyLastUsed", {}
                ),
            )
            access_keys.append(
                {
                    # An identifier, not a secret. AWS never returns the secret.
                    "id": key_id,
                    "active": key["Status"] == "Active",
                    "createdAt": iso(key["CreateDate"]),
                    "lastUsedAt": iso((used or {}).get("LastUsedDate")),
                }
            )
        attached = reader.read(
            "attached policies",
            lambda listed=listed: listed("list_attached_user_policies", "AttachedPolicies"),
        )
        inline = reader.read(
            "inline policies", lambda listed=listed: listed("list_user_policies", "PolicyNames")
        )
        activity = [
            iso(u.get("PasswordLastUsed")),
            *(k["lastUsedAt"] for k in access_keys),
        ]
        yield DiscoveredAsset(
            category="identity",
            resource_type=IAM_USER,
            resource_id=u["Arn"],
            name=name,
            region="global",
            scope_region="global",
            configuration={
                "kind": "iam_user",
                "consoleAccess": console,
                "mfaEnabled": mfa,
                "accessKeys": access_keys,
                "lastActivityAt": max((a for a in activity if a), default=None),
                "policies": [p["PolicyName"] for p in attached or []] + (inline or []),
                "readErrors": reader.errors,
            },
        )


def _trusted_entities(trust_policy: dict[str, Any]) -> list[str]:
    statements = trust_policy.get("Statement", [])
    found: set[str] = set()
    for statement in statements if isinstance(statements, list) else [statements]:
        if statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal", {})
        for value in principal.values() if isinstance(principal, dict) else [principal]:
            found.update(value if isinstance(value, list) else [value])
    return sorted(found)


def iam_roles(session: AwsSession, _account_id: str) -> Iterator[DiscoveredAsset]:
    iam = session.client("iam")
    for r in pages(iam, "list_roles", "Roles"):
        if r["Path"].startswith("/aws-service-role/"):
            continue  # owned and locked by AWS
        name = r["RoleName"]
        reader = Reader()
        attached = reader.read(
            "attached policies",
            lambda name=name: list(
                pages(iam, "list_attached_role_policies", "AttachedPolicies", RoleName=name)
            ),
        )
        inline = reader.read(
            "inline policies",
            lambda name=name: list(pages(iam, "list_role_policies", "PolicyNames", RoleName=name)),
        )
        # Only GetRole says when a role was last used
        detail = reader.read("last used", lambda name=name: iam.get_role(RoleName=name)["Role"])
        yield DiscoveredAsset(
            category="identity",
            resource_type=IAM_ROLE,
            resource_id=r["Arn"],
            name=name,
            region="global",
            scope_region="global",
            configuration={
                "kind": "iam_role",
                "trustedEntities": _trusted_entities(r.get("AssumeRolePolicyDocument") or {}),
                "policies": [p["PolicyName"] for p in attached or []] + (inline or []),
                "lastUsedAt": iso((detail or {}).get("RoleLastUsed", {}).get("LastUsedDate")),
                "readErrors": reader.errors,
            },
        )


def management_events(selectors: dict[str, Any]) -> str:
    """Which management (control-plane) events a trail records."""
    reads = writes = False
    for s in selectors.get("EventSelectors") or []:
        if s.get("IncludeManagementEvents", True):
            kind = s.get("ReadWriteType", "All")
            reads |= kind in ("All", "ReadOnly")
            writes |= kind in ("All", "WriteOnly")
    for s in selectors.get("AdvancedEventSelectors") or []:
        fields = {f["Field"]: f for f in s["FieldSelectors"]}
        if fields.get("eventCategory", {}).get("Equals") != ["Management"]:
            continue
        # Trails often leave out noisy sources such as KMS. Any other filter
        # means it doesn't record everything.
        other = {k: f for k, f in fields.items() if k not in ("eventCategory", "readOnly")}
        source = other.pop("eventSource", None)
        if other or (source and set(source) - {"Field", "NotEquals"}):
            continue
        read_only = fields.get("readOnly", {}).get("Equals")
        reads |= read_only in (None, ["true"])
        writes |= read_only in (None, ["false"])
    if reads and writes:
        return "all"
    return "read_only" if reads else "write_only" if writes else "none"


def trails(session: AwsSession, regions: list[str]) -> Iterator[DiscoveredAsset]:
    # A region lists its own trails, plus copies of multi-region trails from
    # elsewhere. Those can live in a region we don't scan, so include copies
    # and keep each trail once.
    found: dict[str, dict[str, Any]] = {}
    for region in regions:
        client = session.client("cloudtrail", region)
        for t in client.describe_trails(includeShadowTrails=True)["trailList"]:
            found.setdefault(t["TrailARN"], t)

    for arn, t in found.items():
        home = t.get("HomeRegion") or arn.split(":")[3]
        client = session.client("cloudtrail", home)
        reader = Reader()
        status = reader.read("status", lambda c=client, arn=arn: c.get_trail_status(Name=arn))
        events = reader.read(
            "event selectors",
            lambda c=client, arn=arn: management_events(c.get_event_selectors(TrailName=arn)),
        )
        yield DiscoveredAsset(
            category="logging",
            resource_type=TRAIL,
            resource_id=arn,
            name=t["Name"],
            region=home,
            scope_region="global",
            configuration={
                "kind": "cloudtrail_trail",
                "multiRegion": bool(t.get("IsMultiRegionTrail")),
                "isLogging": status["IsLogging"] if status else None,
                "deliveryError": (status.get("LatestDeliveryError") or None) if status else None,
                "managementEvents": events,
                "logFileValidation": bool(t.get("LogFileValidationEnabled")),
                "kmsEncrypted": bool(t.get("KmsKeyId")),
                "s3Bucket": t.get("S3BucketName"),
                "organizationTrail": bool(t.get("IsOrganizationTrail")),
                "readErrors": reader.errors,
            },
        )


def account(_session: AwsSession, account_id: str) -> Iterator[DiscoveredAsset]:
    """Gives account-wide checks, like "is there a trail?", something to attach to."""
    yield DiscoveredAsset(
        category="identity",
        resource_type=ACCOUNT,
        resource_id=f"arn:aws:iam::{account_id}:root",
        name=f"AWS account {account_id}",
        region="global",
        scope_region="global",
        configuration={"kind": "aws_account", "accountId": account_id},
    )
