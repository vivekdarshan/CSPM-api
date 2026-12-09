"""Runs every collector and records what could and couldn't be read."""

import logging
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor, as_completed

from app.aws.sessions import AWS_ERRORS, AwsSession, error_code
from app.scanning.collectors import ec2, other, s3
from app.scanning.progress import NullReporter, ProgressReporter
from app.scanning.types import (
    ACCOUNT,
    BUCKET,
    DB_INSTANCE,
    IAM_ROLE,
    IAM_USER,
    INSTANCE,
    SECURITY_GROUP,
    TRAIL,
    VOLUME,
    DiscoveredAsset,
    Discovery,
    ScopeResult,
)

log = logging.getLogger(__name__)

MAX_THREADS = 8

Collector = Callable[[], Iterator[DiscoveredAsset]]

REGIONAL = {
    INSTANCE: ec2.instances,
    SECURITY_GROUP: ec2.security_groups,
    VOLUME: ec2.volumes,
    DB_INSTANCE: other.db_instances,
}
GLOBAL = {
    ACCOUNT: other.account,
    BUCKET: s3.buckets,
    IAM_USER: other.iam_users,
    IAM_ROLE: other.iam_roles,
}


def _collect(
    resource_type: str, region: str, collector: Collector
) -> tuple[ScopeResult, list[DiscoveredAsset]]:
    found: list[DiscoveredAsset] = []
    try:
        for asset in collector():
            found.append(asset)
    except AWS_ERRORS as e:
        error = error_code(e)
        log.warning("Couldn't list %s in %s: %s", resource_type, region, error)
    except Exception as e:  # one bad response must not lose the whole scan
        error = "Unexpected response"
        # Not the traceback: it could include customer data
        log.error("Failed to read %s in %s: %s", resource_type, region, type(e).__name__)
    else:
        return ScopeResult(resource_type, region, complete=True), found
    # What was found is still real. Anything missing proves nothing.
    return ScopeResult(resource_type, region, complete=False, error=error), found


def discover(
    session: AwsSession,
    account_id: str,
    regions: list[str],
    reporter: ProgressReporter | None = None,
) -> Discovery:
    reporter = reporter or NullReporter()
    jobs: list[tuple[str, str, Collector]] = [
        (resource_type, "global", lambda f=function: f(session, account_id))
        for resource_type, function in GLOBAL.items()
    ]
    jobs.append((TRAIL, "global", lambda: other.trails(session, regions)))
    jobs.extend(
        (resource_type, region, lambda f=function, r=region: f(session, r))
        for resource_type, function in REGIONAL.items()
        for region in regions
    )

    reporter.update(
        force=True, phase="discovering", scopesDone=0, scopesTotal=len(jobs), resources=0
    )
    done: list[tuple[ScopeResult, list[DiscoveredAsset]] | None] = [None] * len(jobs)
    with ThreadPoolExecutor(MAX_THREADS) as pool:
        futures = {pool.submit(_collect, *job): index for index, job in enumerate(jobs)}
        for future in as_completed(futures):
            done[futures[future]] = scope_and_assets = future.result()
            reporter.update(add={"scopesDone": 1, "resources": len(scope_and_assets[1])})

    # Same order every time, whichever thread finished first
    result = Discovery(regions=regions)
    for scope, assets in filter(None, done):
        result.scopes.append(scope)
        result.assets.extend(assets)
    return result
