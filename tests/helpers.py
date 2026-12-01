"""Ready-made discovery data and a way to save it as a finished scan."""

from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import insert

from app.core.db import api_engine, tenant_transaction, worker_engine
from app.models import ScanRun
from app.scanning.engine import Job, save_scan
from app.scanning.types import (
    ACCOUNT,
    BUCKET,
    DB_INSTANCE,
    IAM_USER,
    SECURITY_GROUP,
    TRAIL,
    VOLUME,
    DiscoveredAsset,
    Discovery,
    ScopeResult,
)
from app.worker.main import claim

REGION = "us-east-1"
ON = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}
OFF = dict.fromkeys(ON, False)


def asset(resource_type: str, resource_id: str, config: dict[str, Any], region: str = REGION):
    is_global = resource_type in (BUCKET, IAM_USER, TRAIL, ACCOUNT)
    return DiscoveredAsset(
        category="storage",
        resource_type=resource_type,
        resource_id=resource_id,
        name=resource_id,
        region=region if not is_global or resource_type in (BUCKET, TRAIL) else "global",
        scope_region="global" if is_global else region,
        configuration=config,
    )


def bucket(name: str = "data", **config) -> DiscoveredAsset:
    return asset(
        BUCKET,
        name,
        {
            "publicPolicy": False,
            "publicAcl": False,
            "aclsDisabled": True,
            "effectiveBlock": ON,
            "bucketBlock": ON,
            "accountBlock": OFF,
            "organization": {"member": False, "blockPublicAccess": False, "errors": []},
            "encryption": "SSE-S3",
            "versioning": True,
            **config,
        },
    )


def rule(source: str, start: int | None, end: int | None = None, protocol: str = "tcp", **extra):
    return {
        "protocol": protocol,
        "ports": "",
        "fromPort": start,
        "toPort": start if end is None else end,
        "source": source,
        "cidrs": [source],
        "description": None,
        **extra,
    }


def group(*rules, group_id: str = "sg-1", attached: int | None = 1, public: int | None = 0):
    return asset(
        SECURITY_GROUP,
        group_id,
        {"inboundRules": list(rules), "attachedResources": attached, "publicResources": public},
    )


def database(**config) -> DiscoveredAsset:
    return asset(
        DB_INSTANCE,
        "db-1",
        {
            "publiclyAccessible": True,
            "storageEncrypted": True,
            "port": 5432,
            "securityGroupIds": ["sg-1"],
            **config,
        },
    )


def user(**config) -> DiscoveredAsset:
    return asset(IAM_USER, "alice", {"consoleAccess": True, "mfaEnabled": False, **config})


def volume(encrypted: bool | None) -> DiscoveredAsset:
    return asset(VOLUME, "vol-1", {"encrypted": encrypted})


def trail(name: str = "main", **config) -> DiscoveredAsset:
    return asset(
        TRAIL,
        name,
        {
            "multiRegion": True,
            "isLogging": True,
            "deliveryError": None,
            "managementEvents": "all",
            **config,
        },
    )


def account() -> DiscoveredAsset:
    return asset(ACCOUNT, "root", {})


ALL_SCOPES = [
    (BUCKET, "global"),
    (IAM_USER, "global"),
    (TRAIL, "global"),
    (ACCOUNT, "global"),
    (SECURITY_GROUP, REGION),
    (VOLUME, REGION),
    (DB_INSTANCE, REGION),
]


def discovery(*assets: DiscoveredAsset, failed: tuple = ()) -> Discovery:
    return Discovery(
        regions=[REGION],
        assets=list(assets),
        scopes=[
            ScopeResult(t, r, (t, r) not in failed, "AccessDenied" if (t, r) in failed else None)
            for t, r in ALL_SCOPES
        ],
    )


def queue(tenant_id: UUID, account_id: UUID) -> UUID:
    scan_id = uuid4()
    with tenant_transaction(api_engine(), tenant_id) as db:
        db.execute(
            insert(ScanRun).values(
                id=scan_id, tenant_id=tenant_id, cloud_account_id=account_id, trigger="manual"
            )
        )
    return scan_id


def start(tenant_id: UUID, account_id: UUID, worker: str = "test-worker") -> Job:
    scan_id = queue(tenant_id, account_id)
    job = claim(worker_engine(), worker)
    assert job is not None and job.scan_id == scan_id
    return job


def scan(tenant_id: UUID, account_id: UUID, found: Discovery) -> str:
    return save_scan(worker_engine(), start(tenant_id, account_id), found)
