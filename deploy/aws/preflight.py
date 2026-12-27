"""Read-only AWS inventory checks for a closed sensor stack. No changes or secret reads."""

import argparse
import ipaddress
import json
import os
import re
import subprocess

from install import network_settings


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(args, read):
    identity = read("sts", "get-caller-identity")
    require(identity["Account"] == args.account, "Account mismatch. Check the SSO profile.")
    require(":assumed-role/" in identity["Arn"], "Use a dedicated assumed deployment role.")
    require(
        args.topic.split(":")[2:5] == ["sns", args.region, args.account],
        "Expected a regional SNS ARN in the deployment account.",
    )
    origin = args.origin.split(",")
    require(len(origin) == 2 and len({*origin, args.private}) == 3, "Use three distinct subnets.")
    subnets = {
        s["SubnetId"]: s
        for s in read("ec2", "describe-subnets", "--subnet-ids", args.private, *origin)["Subnets"]
    }
    require(
        set(subnets) == {args.private, *origin}
        and all(s["VpcId"] == args.vpc and s["State"] == "available" for s in subnets.values()),
        "Subnet missing or outside the intended VPC.",
    )
    host = subnets[args.private]
    zones = {subnets[key]["AvailabilityZone"] for key in origin}
    require(
        len(zones) == 2 and host["AvailabilityZone"] in zones,
        "The ALB needs two zones including the host zone.",
    )
    require(
        not host["MapPublicIpOnLaunch"]
        and not host["AssignIpv6AddressOnCreation"]
        and host["AvailableIpAddressCount"] >= 1,
        "Host subnet must be private with free capacity.",
    )
    cidrs = [subnets[key]["CidrBlock"] for key in origin]
    network_settings(str(ipaddress.ip_network(host["CidrBlock"])[4]), cidrs)
    require(
        all(subnets[key]["AvailableIpAddressCount"] >= 8 for key in origin),
        "Each ALB subnet requires eight free addresses.",
    )
    vpc_filter = f"Name=vpc-id,Values={args.vpc}"
    tables = read("ec2", "describe-route-tables", "--filters", vpc_filter)["RouteTables"]
    associations = {
        a.get("SubnetId"): t["Routes"]
        for t in tables
        for a in t["Associations"]
        if a.get("Main") or a.get("SubnetId")
    }
    for subnet in subnets:
        routes = associations.get(subnet, associations.get(None))
        require(routes, "Missing effective route table.")
        external = [r for r in routes if r.get("GatewayId") != "local"]
        require(not external, "Host and origin subnets must have only local VPC routes.")
        require(
            not subnets[subnet]["MapPublicIpOnLaunch"]
            and not subnets[subnet]["AssignIpv6AddressOnCreation"],
            "Do not auto-assign public or IPv6 addresses.",
        )
    gateways = read(
        "ec2",
        "describe-internet-gateways",
        "--filters",
        f"Name=attachment.vpc-id,Values={args.vpc}",
    )["InternetGateways"]
    require(
        gateways,
        "CloudFront VPC origins require an attached internet gateway without a subnet route.",
    )
    endpoints = read("ec2", "describe-vpc-endpoints", "--filters", vpc_filter)["VpcEndpoints"]
    available = {
        e["ServiceName"]
        for e in endpoints
        if e["State"] == "available"
        and e["VpcEndpointType"] == "Interface"
        and e.get("PrivateDnsEnabled")
        and any(g["GroupId"] == args.endpoint_group for g in e.get("Groups", []))
    }
    for service in ("ssm", "ssmmessages"):
        require(
            f"com.amazonaws.{args.region}.{service}" in available,
            f"Missing private {service} endpoint with the expected security group.",
        )
    require(
        read("ec2", "get-ebs-encryption-by-default")["EbsEncryptionByDefault"],
        "EBS encryption by default is disabled.",
    )
    images = read("ec2", "describe-images", "--image-ids", args.image)["Images"]
    require(
        len(images) == 1
        and images[0]["Architecture"] == "x86_64"
        and images[0]["State"] == "available"
        and not images[0]["Public"]
        and images[0]["RootDeviceType"] == "ebs"
        and images[0]["OwnerId"] == args.image_owner,
        "Expected an available private x86-64 EBS AMI from the approved image account.",
    )
    topic = read("sns", "get-topic-attributes", "--topic-arn", args.topic)["Attributes"]
    require(int(topic["SubscriptionsConfirmed"]) >= 1, "Confirm an operations alarm subscription.")
    return {
        "account": args.account,
        "region": args.region,
        "alb_subnet_cidrs": cidrs,
        "result": "Inventory checks passed. No resources changed.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in (
        "profile",
        "account",
        "region",
        "vpc",
        "private",
        "origin",
        "endpoint-group",
        "image",
        "image-owner",
        "topic",
    ):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    if not all(re.fullmatch(r"[0-9]{12}", v) for v in (args.account, args.image_owner)):
        parser.error("Expected 12-digit AWS account IDs.")

    def read(service, action, *params):
        command = [
            "aws",
            "--no-cli-pager",
            "--profile",
            args.profile,
            "--region",
            args.region,
            "--output",
            "json",
            service,
            action,
            *params,
        ]
        data = subprocess.check_output(
            command,
            timeout=45,
            env={
                **os.environ,
                "AWS_EC2_METADATA_DISABLED": "true",
                "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
                "AWS_CLI_AUTO_PROMPT": "off",
            },
        )
        return json.loads(data)

    try:
        print(json.dumps(verify(args, read), indent=2))
    except (ValueError, KeyError, subprocess.SubprocessError, OSError) as exc:
        parser.exit(1, f"Preflight failed. Keep exposure closed. {exc}\n")


if __name__ == "__main__":
    main()
