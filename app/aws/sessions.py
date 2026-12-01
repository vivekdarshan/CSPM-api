"""Short-lived AWS sessions for customer accounts.

Temporary credentials stay in this process's memory. They are never logged,
returned to a caller or written to the database.
"""

import re
import threading
from collections.abc import Callable
from typing import Any

import boto3
import botocore.session
from botocore.config import Config
from botocore.credentials import RefreshableCredentials
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    CredentialRetrievalError,
    NoCredentialsError,
    PartialCredentialsError,
)

from app.aws.permissions import SESSION_POLICY

# Standard AWS partition only: GovCloud and China need their own platform account
ROLE_ARN = re.compile(r"^arn:aws:iam::(\d{12}):role/[\w+=,.@/-]{1,512}$")

TEST_SESSION_SECONDS = 900  # the shortest AWS allows
# Botocore renews credentials 15 minutes before they expire, so a long scan
# gets a new session about every 15 minutes
SCAN_SESSION_SECONDS = 1800

HOME_REGION = "us-east-1"

# Adaptive mode backs off and slows down when AWS throttles us
SCAN_CONFIG = Config(
    retries={"mode": "adaptive", "max_attempts": 8},
    connect_timeout=10,
    read_timeout=30,
    max_pool_connections=20,
)
# Used while a person is waiting for the result
INTERACTIVE_CONFIG = Config(
    retries={"mode": "standard", "max_attempts": 3}, connect_timeout=5, read_timeout=10
)

ACCESS_DENIED_CODES = frozenset(
    {
        "AccessDenied",
        "AccessDeniedException",
        "AuthorizationError",
        "UnauthorizedOperation",
    }
)


class PlatformAwsError(Exception):
    """The platform's own AWS credentials are missing or don't work."""


class RoleAccessDenied(Exception):
    """The customer's role can't be assumed. They need to fix it."""


def error_code(error: Exception) -> str:
    if isinstance(error, ClientError):
        return error.response.get("Error", {}).get("Code", "Unknown")
    return type(error).__name__


def _sts(config: Config):
    return boto3.session.Session().client("sts", region_name=HOME_REGION, config=config)


def assume_role(
    role_arn: str,
    external_id: str | None,
    session_name: str,
    duration: int = TEST_SESSION_SECONDS,
    config: Config = INTERACTIVE_CONFIG,
) -> dict[str, Any]:
    """Returns STS credentials limited to our read-only actions."""
    if not ROLE_ARN.match(role_arn):
        raise ValueError("invalid role ARN")
    params: dict[str, Any] = {
        "RoleArn": role_arn,
        "RoleSessionName": session_name,
        "DurationSeconds": duration,
        "Policy": SESSION_POLICY,
    }
    if external_id is not None:
        params["ExternalId"] = external_id
    try:
        return _sts(config).assume_role(**params)["Credentials"]
    except (NoCredentialsError, PartialCredentialsError, CredentialRetrievalError) as e:
        raise PlatformAwsError("The platform has no AWS credentials.") from e
    except ClientError as e:
        code = error_code(e)
        if code in ACCESS_DENIED_CODES:
            raise RoleAccessDenied(code) from e
        if code in {
            "InvalidClientTokenId",
            "ExpiredToken",
            "SignatureDoesNotMatch",
            "UnrecognizedClientException",
        }:
            raise PlatformAwsError("The platform's AWS credentials were rejected.") from e
        raise


class AwsSession:
    """Creates and reuses clients. Safe to share between threads."""

    def __init__(self, session: boto3.session.Session, config: Config):
        self._session, self._config = session, config
        self._clients: dict[tuple[str, str], Any] = {}
        self._lock = threading.Lock()

    def client(self, service: str, region: str = HOME_REGION):
        # boto3 clients are thread-safe, but creating them is not
        with self._lock:
            key = (service, region)
            if key not in self._clients:
                self._clients[key] = self._session.client(
                    service, region_name=region, config=self._config
                )
            return self._clients[key]


def short_session(credentials: dict[str, Any]) -> AwsSession:
    return AwsSession(
        boto3.session.Session(
            aws_access_key_id=credentials["AccessKeyId"],
            aws_secret_access_key=credentials["SecretAccessKey"],
            aws_session_token=credentials["SessionToken"],
        ),
        INTERACTIVE_CONFIG,
    )


def scan_session(
    role_arn: str,
    external_id: str,
    session_name: str,
    on_assumed: Callable[[], None],
) -> AwsSession:
    """A session that renews itself. Calls on_assumed each time, for auditing."""

    def refresh() -> dict[str, str]:
        c = assume_role(role_arn, external_id, session_name, SCAN_SESSION_SECONDS, SCAN_CONFIG)
        on_assumed()
        return {
            "access_key": c["AccessKeyId"],
            "secret_key": c["SecretAccessKey"],
            "token": c["SessionToken"],
            "expiry_time": c["Expiration"].isoformat(),
        }

    credentials = RefreshableCredentials.create_from_metadata(
        metadata=refresh(), refresh_using=refresh, method="sts-assume-role"
    )
    core = botocore.session.get_session()
    core._credentials = credentials  # botocore has no public way to set these
    return AwsSession(boto3.session.Session(botocore_session=core), SCAN_CONFIG)


def enabled_regions(session: AwsSession) -> list[str]:
    """Regions the account can use, leaving out ones it hasn't opted in to."""
    response = session.client("ec2").describe_regions(AllRegions=False)
    return sorted(
        r["RegionName"]
        for r in response["Regions"]
        if r.get("OptInStatus", "opt-in-not-required") != "not-opted-in"
    )


AWS_ERRORS = (ClientError, BotoCoreError)
