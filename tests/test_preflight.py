"""Offline AWS acceptance checks using only synthetic account inventory."""

import runpy
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def inventory(monkeypatch):
    folder = Path(__file__).resolve().parents[1] / "deploy/aws"
    monkeypatch.syspath_prepend(str(folder))
    verify = runpy.run_path(str(folder / "preflight.py"))["verify"]
    args = SimpleNamespace(
        account="123456789012",
        region="eu-north-1",
        vpc="vpc-test",
        private="p",
        origin="a,b",
        image="ami-test",
        image_owner="123456789012",
        endpoint_group="sg-test",
        topic="arn:aws:sns:eu-north-1:123456789012:alarm",
    )
    aws = {
        "get-caller-identity": {
            "Account": args.account,
            "Arn": "arn:aws:sts::123456789012:assumed-role/test/user",
        },
        "describe-subnets": {
            "Subnets": [
                {
                    "SubnetId": key,
                    "VpcId": args.vpc,
                    "State": "available",
                    "CidrBlock": f"10.0.{i}.0/24",
                    "AvailabilityZone": "b" if key == "b" else "a",
                    "MapPublicIpOnLaunch": False,
                    "AssignIpv6AddressOnCreation": False,
                    "AvailableIpAddressCount": 20,
                }
                for i, key in enumerate("pab")
            ]
        },
        "describe-internet-gateways": {"InternetGateways": [{"InternetGatewayId": "igw-test"}]},
        "describe-route-tables": {
            "RouteTables": [
                {"Associations": [{"Main": True}], "Routes": [{"GatewayId": "local"}]},
                {
                    "Associations": [{"SubnetId": "a"}, {"SubnetId": "b"}],
                    "Routes": [{"GatewayId": "local"}],
                },
            ]
        },
        "describe-vpc-endpoints": {
            "VpcEndpoints": [
                {
                    "ServiceName": "com.amazonaws.eu-north-1." + name,
                    "State": "available",
                    "VpcEndpointType": "Interface",
                    "PrivateDnsEnabled": True,
                    "Groups": [{"GroupId": args.endpoint_group}],
                }
                for name in ("ssm", "ssmmessages")
            ]
        },
        "get-ebs-encryption-by-default": {"EbsEncryptionByDefault": True},
        "describe-images": {
            "Images": [
                {
                    "Architecture": "x86_64",
                    "State": "available",
                    "RootDeviceType": "ebs",
                    "OwnerId": args.account,
                    "Public": False,
                }
            ]
        },
        "get-topic-attributes": {"Attributes": {"SubscriptionsConfirmed": "1"}},
    }

    def check():
        return verify(args, lambda service, action, *params: aws[action])

    return aws, check


def test_private_inventory(inventory):
    _, check = inventory
    assert check()["alb_subnet_cidrs"] == ["10.0.1.0/24", "10.0.2.0/24"]


@pytest.mark.parametrize(
    "path,value",
    [
        (("get-caller-identity", "Account"), "000000000000"),
        (("describe-subnets", "Subnets", 1, "CidrBlock"), "10.0.1.0/28"),
        (("describe-subnets", "Subnets", 1, "AvailableIpAddressCount"), 7),
        (("describe-route-tables", "RouteTables", 0, "Routes"), [{"GatewayId": "igw-test"}]),
        (("describe-vpc-endpoints", "VpcEndpoints", 0, "PrivateDnsEnabled"), False),
        (("get-ebs-encryption-by-default", "EbsEncryptionByDefault"), False),
        (("describe-images", "Images", 0, "Public"), True),
        (("describe-internet-gateways", "InternetGateways"), []),
        (("describe-route-tables", "RouteTables", 1, "Routes"), [{"GatewayId": "igw-direct"}]),
        (("get-topic-attributes", "Attributes", "SubscriptionsConfirmed"), "0"),
    ],
)
def test_preflight_fails_closed(inventory, path, value):
    data, check = inventory
    for part in path[:-1]:
        data = data[part]
    data[path[-1]] = value
    with pytest.raises(ValueError):
        check()
