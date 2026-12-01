"""The logic behind each check.

Every function is deterministic: it uses only collected data, with no network
calls, randomness or AI. If the data needed for a decision is missing, the
result is "unknown", never a pass.

Exposure describes reachability, separately from the setting being wrong:
  confirmed  everything that controls access was read, and it is public
  likely     what we can read is public, but something we can't read could
             still block it (for example an organisation policy or network ACL)
  potential  the setting is unsafe, but something else blocks access today
  none       not reachable because of this setting
  unknown    there isn't enough data to say
"""

import ipaddress
import shlex
from typing import Any

from app.scanning.types import (
    SECURITY_GROUP,
    TRAIL,
    DiscoveredAsset,
    Discovery,
    Result,
)

NOT_READ = "The setting couldn't be read, so this wasn't evaluated."


def _simple(value: bool | None, good: str, bad: str, severity: str, control: str | None = None):
    """A check on one true/false setting."""
    if value is None:
        controls = {control: "unknown"} if control else {}
        return Result("unknown", NOT_READ, exposure="unknown", controls=controls)
    controls = {control: "pass" if value else "fail"} if control else {}
    if value:
        return Result("pass", good, controls=controls)
    return Result("fail", bad, severity=severity, controls=controls)


# ---------------------------------------------------------------- S3


def s3_public_access(asset: DiscoveredAsset, _: Discovery) -> Result:
    """Combines the bucket policy, ACLs, object ownership and Block Public
    Access at bucket, account and organisation level."""
    c = asset.configuration
    block: dict[str, bool | None] = c["effectiveBlock"]
    organization = c["organization"]
    evidence = {
        key: c[key]
        for key in (
            "publicPolicy",
            "publicAcl",
            "aclsDisabled",
            "bucketBlock",
            "accountBlock",
            "effectiveBlock",
            "organization",
        )
    }

    def route(public: bool | None, blocked: bool | None) -> bool | None:
        """Whether one way in is open. None if we can't tell."""
        if public is False or blocked is True:
            return False
        return None if public is None or blocked is None else True

    policy_open = route(c["publicPolicy"], block["RestrictPublicBuckets"])
    acl_blocks = (c["aclsDisabled"], block["IgnorePublicAcls"])
    acl_blocked = True if True in acl_blocks else None if None in acl_blocks else False
    acl_open = route(c["publicAcl"], acl_blocked)

    if policy_open or acl_open:
        ways = [n for n, is_open in (("bucket policy", policy_open), ("ACL", acl_open)) if is_open]
        reason = f"The {' and '.join(ways)} allow{'s' if len(ways) == 1 else ''} public access."
        if organization["member"] is False:
            exposure = "confirmed"
            reason += " No Block Public Access setting stops it."
        else:
            exposure = "likely"
            reason += (
                " No Block Public Access setting we can read stops it. Your AWS organisation may"
                " still block it with a policy that this account can't read."
            )
        return Result(
            "fail",
            reason,
            severity="critical",
            exposure=exposure,
            title="S3 bucket is publicly accessible",
            evidence=evidence,
            controls={"2.1.4": "fail"},
        )

    if policy_open is None or acl_open is None:
        return Result(
            "unknown",
            "Some access settings couldn't be read, so we can't tell if the bucket is public.",
            exposure="unknown",
            evidence=evidence,
            controls={"2.1.4": "unknown"},
        )

    if all(block.values()):
        return Result(
            "pass",
            "Block Public Access is fully on.",
            evidence=evidence,
            controls={"2.1.4": "pass"},
        )
    if False not in block.values():
        return Result(
            "unknown",
            "The bucket isn't public now, but some Block Public Access settings couldn't be read.",
            evidence=evidence,
            controls={"2.1.4": "unknown"},
        )
    if c["publicPolicy"] or c["publicAcl"]:
        return Result(
            "fail",
            "A public bucket policy or ACL exists, but other settings block it. Changing one of"
            " them would make the bucket public.",
            severity="medium",
            exposure="potential",
            title="S3 bucket could become public",
            evidence=evidence,
            controls={"2.1.4": "fail"},
        )
    return Result(
        "fail",
        "The bucket isn't public. But Block Public Access isn't fully on, so a later policy or ACL"
        " change could make it public.",
        severity="low",
        exposure="potential",
        title="S3 Block Public Access is not fully on",
        evidence=evidence,
        controls={"2.1.4": "fail"},
    )


def s3_encryption(asset: DiscoveredAsset, _: Discovery) -> Result:
    value = asset.configuration["encryption"]
    return _simple(
        None if value is None else value != "none",
        f"Default encryption is on ({value}).",
        "The bucket has no default encryption.",
        "medium",
    )


def s3_versioning(asset: DiscoveredAsset, _: Discovery) -> Result:
    return _simple(
        asset.configuration["versioning"],
        "Versioning is on.",
        "Versioning is off, so deleted or overwritten objects can't be recovered.",
        "low",
    )


# ---------------------------------------------------------------- security groups


def open_to_world(
    rules: list[dict[str, Any]], port: int, protocols: tuple[str, ...]
) -> tuple[set[int], list[dict[str, Any]], bool]:
    """Returns (IP versions open to everyone, rules for this port, any unreadable).

    Adjacent ranges are merged first, so splitting the internet into two rules
    (0.0.0.0/1 and 128.0.0.0/1) is still caught.
    """
    matching, networks, unreadable = [], {4: [], 6: []}, False
    for rule in rules:
        if rule["protocol"] not in (*protocols, "all"):
            continue
        if rule["fromPort"] is not None and not rule["fromPort"] <= port <= rule["toPort"]:
            continue
        matching.append(rule)
        if rule["cidrs"] is None:
            unreadable = True
            continue
        for cidr in rule["cidrs"]:
            network = ipaddress.ip_network(cidr, strict=False)
            networks[network.version].append(network)
    versions = {
        version
        for version, found in networks.items()
        if any(n.prefixlen == 0 for n in ipaddress.collapse_addresses(found))
    }
    return versions, matching, unreadable


def _admin_port(asset: DiscoveredAsset, port: int, service: str, protocols: tuple[str, ...]):
    c = asset.configuration
    versions, matching, unreadable = open_to_world(c["inboundRules"], port, protocols)
    attached, public = c["attachedResources"], c["publicResources"]
    evidence = {
        "port": port,
        "matchingRules": matching,
        "attachedResources": attached,
        "publicResources": public,
    }

    def control(version: int) -> str:
        if version in versions:
            return "fail"
        return "unknown" if unreadable else "pass"

    controls = {"5.2": control(4), "5.3": control(6)}

    if not versions:
        if unreadable:
            return Result(
                "unknown",
                f"A rule for port {port} uses a prefix list that couldn't be read.",
                exposure="unknown",
                evidence=evidence,
                controls=controls,
            )
        return Result(
            "pass",
            f"{service} (port {port}) is not open to the internet.",
            evidence=evidence,
            controls=controls,
        )

    reason = f"The group allows {service} (port {port}) from any address. "
    if public is None:
        severity, exposure = "high", "unknown"
        reason += "We couldn't read which resources use it."
    elif public > 0:
        severity, exposure = "high", "likely"
        reason += (
            f"It is used by {public} network interface{'s' if public != 1 else ''} with a public"
            " address. Route tables and network ACLs aren't checked, and could still block access."
        )
    elif attached:
        severity, exposure = "medium", "potential"
        reason += "Nothing that uses it has a public address, so it isn't reachable directly."
    else:
        severity, exposure = "low", "potential"
        reason += "Nothing uses the group at the moment."

    # Only suggest a command when it exactly matches the single rule at fault
    cli = None
    if len(matching) == 1 and not unreadable:
        rule = matching[0]
        exact = rule["protocol"] == "tcp" and rule["fromPort"] == rule["toPort"] == port
        if exact and rule["source"] == "0.0.0.0/0":
            cli = (
                f"aws ec2 revoke-security-group-ingress --group-id {shlex.quote(asset.resource_id)}"
                f" --protocol tcp --port {port} --cidr 0.0.0.0/0 --region {asset.region}"
            )
    return Result(
        "fail",
        reason,
        severity=severity,
        exposure=exposure,
        evidence=evidence,
        controls=controls,
        cli=cli,
    )


def sg_ssh(asset: DiscoveredAsset, _: Discovery) -> Result:
    return _admin_port(asset, 22, "SSH", ("tcp",))


def sg_rdp(asset: DiscoveredAsset, _: Discovery) -> Result:
    return _admin_port(asset, 3389, "RDP", ("tcp", "udp"))


# ---------------------------------------------------------------- EBS and RDS


def ebs_encryption(asset: DiscoveredAsset, _: Discovery) -> Result:
    return _simple(
        asset.configuration["encrypted"],
        "The volume is encrypted.",
        "The volume is not encrypted. Snapshots made from it won't be encrypted either.",
        "medium",
    )


def rds_encryption(asset: DiscoveredAsset, _: Discovery) -> Result:
    return _simple(
        asset.configuration["storageEncrypted"],
        "Storage is encrypted.",
        "Storage is not encrypted, so neither are its automated backups and snapshots.",
        "medium",
        "2.3.1",
    )


def rds_public(asset: DiscoveredAsset, discovery: Discovery) -> Result:
    c = asset.configuration
    public, port = c["publiclyAccessible"], c["port"]
    if public is None:
        return Result("unknown", NOT_READ, exposure="unknown", controls={"2.3.3": "unknown"})
    if not public:
        return Result("pass", "Public access is off.", controls={"2.3.3": "pass"})

    groups = {
        group_id: discovery.find(SECURITY_GROUP, asset.region, group_id)
        for group_id in c["securityGroupIds"]
    }
    open_groups, unreadable = [], port is None or not groups
    for group_id, group in groups.items():
        if group is None:
            unreadable = True
        elif port is not None:
            versions, _rules, hidden = open_to_world(
                group.configuration["inboundRules"], port, ("tcp",)
            )
            unreadable |= hidden
            if versions:
                open_groups.append(group_id)

    if open_groups:
        severity, exposure, title = "critical", "likely", "RDS database is open to the internet"
        reason = (
            f"Public access is on, and {', '.join(open_groups)} allows port {port} from any"
            " address. Route tables and network ACLs aren't checked, and could still block access."
        )
    elif unreadable:
        severity, exposure, title = "high", "unknown", None
        reason = "Public access is on. We couldn't read all of its network rules."
    else:
        severity, exposure, title = "medium", "potential", None
        reason = (
            "Public access is on, but its security groups don't allow connections from any"
            " address. A rule change could expose it."
        )
    return Result(
        "fail",
        reason,
        severity=severity,
        exposure=exposure,
        title=title,
        evidence={
            "publiclyAccessible": True,
            "port": port,
            "securityGroups": list(groups),
            "openSecurityGroups": open_groups,
        },
        controls={"2.3.3": "fail"},
        cli=(
            f"aws rds modify-db-instance --db-instance-identifier {shlex.quote(asset.name)}"
            f" --no-publicly-accessible --apply-immediately --region {asset.region}"
        ),
    )


# ---------------------------------------------------------------- IAM


def iam_user_mfa(asset: DiscoveredAsset, _: Discovery) -> Result:
    c = asset.configuration
    evidence = {"consoleAccess": c["consoleAccess"], "mfaEnabled": c["mfaEnabled"]}
    if c["mfaEnabled"] is True:
        return Result("pass", "MFA is on.", evidence=evidence, controls={"1.10": "pass"})
    if c["consoleAccess"] is False:
        # Without a password there's no sign-in for MFA to protect. Access keys
        # are a separate risk that this check doesn't cover.
        return Result(
            "not_applicable",
            "The user has no console password, so there is no sign-in for MFA to protect.",
            evidence=evidence,
        )
    if c["consoleAccess"] is None or c["mfaEnabled"] is None:
        return Result("unknown", NOT_READ, evidence=evidence, controls={"1.10": "unknown"})
    return Result(
        "fail",
        "The user can sign in to the AWS console with only a password.",
        severity="high",
        evidence=evidence,
        controls={"1.10": "fail"},
    )


# ---------------------------------------------------------------- CloudTrail


def cloudtrail_logging(_: DiscoveredAsset, discovery: Discovery) -> Result:
    """Passes if at least one trail covers every region, is logging, records all
    management events and is delivering its logs."""
    trails = discovery.of_type(TRAIL)
    evidence: dict[str, Any] = {"trails": []}
    uncertain = not discovery.is_complete(TRAIL, "global")

    for trail in trails:
        c = trail.configuration
        problems, unknowns = [], []
        if not c["multiRegion"]:
            problems.append("covers one region only")
        if c["isLogging"] is False:
            problems.append("logging is stopped")
        if c["deliveryError"]:
            problems.append(f"log delivery is failing ({c['deliveryError']})")
        if c["managementEvents"] not in (None, "all"):
            problems.append("doesn't record all management events")
        if c["isLogging"] is None:
            unknowns.append("logging status")
        if c["managementEvents"] is None:
            unknowns.append("recorded events")
        evidence["trails"].append(
            {"name": trail.name, "region": trail.region, "problems": problems, "unread": unknowns}
        )
        if not problems and not unknowns:
            return Result(
                "pass",
                f"{trail.name} records all management events in every region.",
                evidence=evidence,
                controls={"3.1": "pass"},
            )
        # It might be a good trail, but we can't see enough to say
        uncertain |= not problems

    if uncertain:
        return Result(
            "unknown",
            "Some trails or their settings couldn't be read, so logging can't be confirmed.",
            evidence=evidence,
            controls={"3.1": "unknown"},
        )
    if not trails:
        reason = "There are no trails, so there is no lasting record of API activity."
    else:
        summary = "; ".join(
            f"{t['name']} {' and '.join(t['problems'])}" for t in evidence["trails"]
        )
        reason = f"No trail records all management events in every region: {summary}."
    return Result("fail", reason, severity="high", evidence=evidence, controls={"3.1": "fail"})
