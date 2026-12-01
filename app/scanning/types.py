"""Data passed between discovery, rules and storage."""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

CheckStatus = Literal["pass", "fail", "not_applicable", "unknown"]
ControlStatus = Literal["pass", "fail", "unknown"]

INSTANCE = "AWS::EC2::Instance"
SECURITY_GROUP = "AWS::EC2::SecurityGroup"
VOLUME = "AWS::EC2::Volume"
DB_INSTANCE = "AWS::RDS::DBInstance"
BUCKET = "AWS::S3::Bucket"
IAM_USER = "AWS::IAM::User"
IAM_ROLE = "AWS::IAM::Role"
TRAIL = "AWS::CloudTrail::Trail"
ACCOUNT = "AWS::Account"

# Low to high. "unknown" isn't ranked: it never counts as an increase.
EXPOSURE_RANK = {"none": 0, "potential": 1, "likely": 2, "confirmed": 3}
SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class DiscoveredAsset:
    category: str
    resource_type: str
    resource_id: str
    name: str
    region: str
    # The region it was listed from. "global" for S3, IAM and CloudTrail.
    scope_region: str
    configuration: dict[str, Any]
    tags: dict[str, str] = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.resource_type, self.region, self.resource_id)


@dataclass
class ScopeResult:
    """Whether one resource type was listed in full in one region."""

    resource_type: str
    region: str
    complete: bool
    error: str | None = None


@dataclass
class Discovery:
    regions: list[str]
    assets: list[DiscoveredAsset] = field(default_factory=list)
    scopes: list[ScopeResult] = field(default_factory=list)

    def find(self, resource_type: str, region: str, resource_id: str) -> DiscoveredAsset | None:
        if not hasattr(self, "_index"):
            self._index = {a.key: a for a in self.assets}
        return self._index.get((resource_type, region, resource_id))

    def of_type(self, resource_type: str) -> list[DiscoveredAsset]:
        return [a for a in self.assets if a.resource_type == resource_type]

    def is_complete(self, resource_type: str, region: str) -> bool:
        return any(
            s.complete
            for s in self.scopes
            if s.resource_type == resource_type and s.region == region
        )

    @property
    def problems(self) -> int:
        """Things that couldn't be read. Any at all makes the scan partial."""
        return sum(not s.complete for s in self.scopes) + sum(
            bool(a.configuration.get("readErrors")) for a in self.assets
        )


@dataclass
class Result:
    """One rule's outcome for one asset. Same input, same result, every time."""

    status: CheckStatus
    reason: str
    severity: str = "informational"
    exposure: str = "none"
    title: str | None = None  # overrides the rule's title
    evidence: dict[str, Any] = field(default_factory=dict)
    controls: dict[str, ControlStatus] = field(default_factory=dict)
    cli: str | None = None


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    resource_type: str
    # CIS AWS v3.0.0 controls this rule fully or partly covers
    controls: tuple[str, ...]
    why_it_matters: str
    attack_scenario: str
    impacts: tuple[str, ...]
    exploitability: Literal["easy", "moderate", "hard"]
    fix_summary: str
    fix_steps: tuple[str, ...]
    effort: Literal["minutes", "hours", "days"]
    evaluate: Callable[[DiscoveredAsset, Discovery], Result]
