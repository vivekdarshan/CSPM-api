"""EC2 instances, security groups and EBS volumes."""

from collections.abc import Iterator

from app.aws.sessions import AwsSession
from app.scanning.collectors.common import Reader, iso, pages, tags_to_dict
from app.scanning.types import INSTANCE, SECURITY_GROUP, VOLUME, DiscoveredAsset

_PROTOCOLS = {"-1": "all", "6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}


def instances(session: AwsSession, region: str) -> Iterator[DiscoveredAsset]:
    ec2 = session.client("ec2", region)
    for reservation in pages(ec2, "describe_instances", "Reservations"):
        for i in reservation["Instances"]:
            state = i["State"]["Name"]
            if state in ("terminated", "shutting-down"):
                continue
            tags = tags_to_dict(i.get("Tags"))
            profile = i.get("IamInstanceProfile", {}).get("Arn")
            yield DiscoveredAsset(
                category="compute",
                resource_type=INSTANCE,
                resource_id=i["InstanceId"],
                name=tags.get("Name") or i["InstanceId"],
                region=region,
                scope_region=region,
                tags=tags,
                configuration={
                    "kind": "ec2_instance",
                    "instanceType": i["InstanceType"],
                    "state": "running" if state in ("running", "pending") else "stopped",
                    "publicIp": i.get("PublicIpAddress"),
                    "privateIp": i.get("PrivateIpAddress"),
                    "vpcId": i.get("VpcId"),
                    "securityGroupIds": [g["GroupId"] for g in i.get("SecurityGroups", [])],
                    "iamRole": profile.rsplit("/", 1)[-1] if profile else None,
                    "imdsV2Required": i.get("MetadataOptions", {}).get("HttpTokens") == "required"
                    if "MetadataOptions" in i
                    else None,
                    "launchedAt": iso(i.get("LaunchTime")),
                },
            )


def volumes(session: AwsSession, region: str) -> Iterator[DiscoveredAsset]:
    ec2 = session.client("ec2", region)
    for v in pages(ec2, "describe_volumes", "Volumes"):
        tags = tags_to_dict(v.get("Tags"))
        attachments = v.get("Attachments", [])
        yield DiscoveredAsset(
            category="storage",
            resource_type=VOLUME,
            resource_id=v["VolumeId"],
            name=tags.get("Name") or v["VolumeId"],
            region=region,
            scope_region=region,
            tags=tags,
            configuration={
                "kind": "ebs_volume",
                "sizeGb": v["Size"],
                "volumeType": v["VolumeType"],
                "encrypted": v.get("Encrypted"),
                "attachedTo": attachments[0].get("InstanceId") if attachments else None,
            },
        )


def _is_public(interface: dict) -> bool:
    """Has a public IPv4 address, or any IPv6 address (they are all public)."""
    addresses = [interface, *interface.get("PrivateIpAddresses", [])]
    return bool(interface.get("Ipv6Addresses")) or any(
        a.get("Association", {}).get("PublicIp") for a in addresses
    )


def security_groups(session: AwsSession, region: str) -> Iterator[DiscoveredAsset]:
    ec2 = session.client("ec2", region)

    # How many network interfaces use each group, and how many are public
    shared = Reader()
    interfaces = shared.read(
        "attachments",
        lambda: list(pages(ec2, "describe_network_interfaces", "NetworkInterfaces")),
    )
    attached: dict[str, int] = {}
    public: dict[str, int] = {}
    for interface in interfaces or []:
        for group in interface.get("Groups", []):
            group_id = group["GroupId"]
            attached[group_id] = attached.get(group_id, 0) + 1
            public[group_id] = public.get(group_id, 0) + _is_public(interface)

    prefix_lists: dict[str, list[str] | None] = {}

    for g in pages(ec2, "describe_security_groups", "SecurityGroups"):
        reader = Reader()
        reader.errors.extend(shared.errors)

        def prefix_list_cidrs(list_id: str, reader: Reader = reader) -> list[str] | None:
            # A prefix list can contain 0.0.0.0/0, so look inside it
            if prefix_lists.get(list_id) is None:
                prefix_lists[list_id] = reader.read(
                    f"prefix list {list_id}",
                    lambda: [
                        e["Cidr"]
                        for e in pages(
                            ec2,
                            "get_managed_prefix_list_entries",
                            "Entries",
                            PrefixListId=list_id,
                        )
                    ],
                )
            return prefix_lists[list_id]

        rules = []
        for p in g.get("IpPermissions", []):
            protocol = _PROTOCOLS.get(p["IpProtocol"], p["IpProtocol"])
            start, end = p.get("FromPort"), p.get("ToPort")
            # Only TCP and UDP have port numbers
            if protocol not in ("tcp", "udp") or start is None or start == -1:
                start = end = None
            ports = "All" if start is None else str(start) if start == end else f"{start}-{end}"
            base = {"protocol": protocol, "ports": ports, "fromPort": start, "toPort": end}
            sources = [
                *((r["CidrIp"], [r["CidrIp"]], r) for r in p.get("IpRanges", [])),
                *((r["CidrIpv6"], [r["CidrIpv6"]], r) for r in p.get("Ipv6Ranges", [])),
                *(
                    (r["PrefixListId"], prefix_list_cidrs(r["PrefixListId"]), r)
                    for r in p.get("PrefixListIds", [])
                ),
                # Another security group: never the whole internet
                *((r.get("GroupId", "unknown"), [], r) for r in p.get("UserIdGroupPairs", [])),
            ]
            for source, cidrs, detail in sources:
                rules.append(
                    {
                        **base,
                        "source": source,
                        "cidrs": cidrs,
                        "description": detail.get("Description"),
                    }
                )

        known = interfaces is not None
        yield DiscoveredAsset(
            category="network",
            resource_type=SECURITY_GROUP,
            resource_id=g["GroupId"],
            name=g["GroupName"],
            region=region,
            scope_region=region,
            tags=tags_to_dict(g.get("Tags")),
            configuration={
                "kind": "security_group",
                "vpcId": g.get("VpcId"),
                "description": g.get("Description", ""),
                "inboundRules": rules,
                "attachedResources": attached.get(g["GroupId"], 0) if known else None,
                "publicResources": public.get(g["GroupId"], 0) if known else None,
                "readErrors": reader.errors,
            },
        )
