"""S3 buckets, with everything that decides whether one is really public."""

import json
from collections.abc import Iterator
from typing import Any

from app.aws.sessions import AWS_ERRORS, HOME_REGION, AwsSession, error_code
from app.scanning.collectors.common import Reader, pages, tags_to_dict
from app.scanning.types import BUCKET, DiscoveredAsset

BLOCK_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
_NO_BLOCK = dict.fromkeys(BLOCK_FLAGS, False)
_PUBLIC_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}


def _flags(response: dict[str, Any]) -> dict[str, bool]:
    config = response["PublicAccessBlockConfiguration"]
    return {flag: bool(config.get(flag)) for flag in BLOCK_FLAGS}


def _organization(session: AwsSession, account_id: str) -> dict[str, Any]:
    """Organisation-level controls, as far as a member account can see them.

    A member account can read an organisation-wide S3 public access block. It
    can't read resource control policies (RCPs), which can also block access.
    Many organisations deny these calls, so a failure here doesn't make the scan
    partial. It limits how sure a rule can be that a bucket is public.
    """
    reader = Reader()
    client = session.client("organizations")
    member = reader.read(
        "organization membership",
        lambda: bool(client.describe_organization()),
        absent={"AWSOrganizationsNotInUseException": False},
    )
    if member is False:
        return {"member": False, "blockPublicAccess": False, "errors": []}

    def effective_block() -> bool:
        policy = client.describe_effective_policy(PolicyType="S3_POLICY", TargetId=account_id)
        content = json.loads(policy["EffectivePolicy"]["PolicyContent"])
        value = content.get("s3_attributes", {}).get("public_access_block_configuration")
        if isinstance(value, dict):
            value = value.get("@@assign")
        return value == "all"

    block = reader.read(
        "organization S3 policy",
        effective_block,
        absent={"EffectivePolicyNotFoundException": False},
    )
    return {"member": member, "blockPublicAccess": block, "errors": reader.errors}


def _effective(
    bucket: dict[str, bool] | None, account: dict[str, bool] | None, organization: bool
) -> dict[str, bool | None]:
    """AWS uses the strictest setting of the bucket, account and organisation.

    `organization` is True only if we know it blocks access. If it can't be
    read, calling the result "unknown" would hide a bucket that is probably
    public. Instead, the rule reports "likely" rather than "confirmed".
    """
    result: dict[str, bool | None] = {}
    for flag in BLOCK_FLAGS:
        layers = [
            bucket[flag] if bucket is not None else None,
            account[flag] if account is not None else None,
        ]
        if organization or True in layers:
            result[flag] = True
        else:
            result[flag] = None if None in layers else False
    return result


def _encryption(response: dict[str, Any]) -> str:
    rules = response["ServerSideEncryptionConfiguration"]["Rules"]
    algorithms = {
        r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
        for r in rules
        if "ApplyServerSideEncryptionByDefault" in r
    }
    if algorithms & {"aws:kms", "aws:kms:dsse"}:
        return "SSE-KMS"
    return "SSE-S3" if "AES256" in algorithms else "none"


def buckets(session: AwsSession, account_id: str) -> Iterator[DiscoveredAsset]:
    home = session.client("s3")
    shared = Reader()
    account_block = shared.read(
        "account public access block",
        lambda: _flags(session.client("s3control").get_public_access_block(AccountId=account_id)),
        absent={"NoSuchPublicAccessBlockConfiguration": _NO_BLOCK},
    )
    organization = _organization(session, account_id)

    # S3 only splits its bucket list into pages when asked for a page size
    for b in pages(home, "list_buckets", "Buckets", PaginationConfig={"PageSize": 1000}):
        name = b["Name"]
        reader = Reader()
        reader.errors.extend(shared.errors)

        region = b.get("BucketRegion")
        if not region:
            try:
                location = home.get_bucket_location(Bucket=name).get("LocationConstraint")
            except AWS_ERRORS as e:
                if error_code(e) == "NoSuchBucket":
                    continue  # deleted since we listed it
                # Guessing a region would create a duplicate asset, so let the
                # bucket listing be marked incomplete instead
                raise
            region = {None: HOME_REGION, "": HOME_REGION, "EU": "eu-west-1"}.get(location, location)
        s3 = session.client("s3", region)

        def call(operation: str, s3=s3, name: str = name) -> dict[str, Any]:
            return getattr(s3, operation)(Bucket=name)

        bucket_block = reader.read(
            "public access block",
            lambda call=call: _flags(call("get_public_access_block")),
            absent={"NoSuchPublicAccessBlockConfiguration": _NO_BLOCK},
        )
        public_policy = reader.read(
            "policy status",
            lambda call=call: bool(call("get_bucket_policy_status")["PolicyStatus"]["IsPublic"]),
            absent={"NoSuchBucketPolicy": False},
        )
        acls_disabled = reader.read(
            "object ownership",
            lambda call=call: any(
                r["ObjectOwnership"] == "BucketOwnerEnforced"
                for r in call("get_bucket_ownership_controls")["OwnershipControls"]["Rules"]
            ),
            absent={"OwnershipControlsNotFoundError": False},
        )
        public_acl = reader.read(
            "ACL",
            lambda call=call: any(
                grant.get("Grantee", {}).get("URI") in _PUBLIC_GROUPS
                for grant in call("get_bucket_acl")["Grants"]
            ),
        )
        encryption = reader.read(
            "encryption",
            lambda call=call: _encryption(call("get_bucket_encryption")),
            absent={"ServerSideEncryptionConfigurationNotFoundError": "none"},
        )
        versioning = reader.read(
            "versioning", lambda call=call: call("get_bucket_versioning").get("Status") == "Enabled"
        )
        logging = reader.read(
            "access logging", lambda call=call: "LoggingEnabled" in call("get_bucket_logging")
        )
        tags = reader.read(
            "tags",
            lambda call=call: tags_to_dict(call("get_bucket_tagging")["TagSet"]),
            absent={"NoSuchTagSet": {}},
        )
        if any(e.endswith(": NoSuchBucket") for e in reader.errors):
            continue  # deleted while we were reading it

        effective = _effective(
            bucket_block, account_block, organization["blockPublicAccess"] is True
        )
        if None in effective.values():
            fully_blocked = False if False in effective.values() else None
        else:
            fully_blocked = all(effective.values())

        yield DiscoveredAsset(
            category="storage",
            resource_type=BUCKET,
            resource_id=f"arn:aws:s3:::{name}",
            name=name,
            region=region,
            scope_region="global",
            tags=tags or {},
            configuration={
                "kind": "s3_bucket",
                "blockPublicAccess": fully_blocked,
                "publicPolicy": public_policy,
                "encryption": encryption,
                "versioning": versioning,
                "accessLogging": logging,
                # Needs CloudWatch, which the role doesn't ask for
                "sizeGb": None,
                "publicAcl": public_acl,
                "aclsDisabled": acls_disabled,
                "effectiveBlock": effective,
                "bucketBlock": bucket_block,
                "accountBlock": account_block,
                "organization": organization,
                "readErrors": reader.errors,
            },
        )
